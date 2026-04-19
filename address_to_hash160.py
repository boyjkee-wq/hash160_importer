from __future__ import annotations

import hashlib
import multiprocessing
import os
import shutil
import sys
import uuid
from concurrent.futures import ALL_COMPLETED, FIRST_COMPLETED, ProcessPoolExecutor, wait
from dataclasses import dataclass
from pathlib import Path

if getattr(sys, "frozen", False):
    SCRIPT_DIR = Path(sys.executable).resolve().parent
else:
    SCRIPT_DIR = Path(__file__).resolve().parent

DATABASE_DIR = SCRIPT_DIR / "DATABASE"
OUTPUT_DIR = SCRIPT_DIR / "db"
README_PATH = SCRIPT_DIR / "readme.txt"
OUTPUT_PATH = OUTPUT_DIR / "DATABASE.hash160.bin"
TEXT_EXTENSIONS = {".txt", ".csv", ".tsv", ".log", ".list", ".lst", ".dat"}
RECORD_SIZE = 20
ADDRESS_BATCH_SIZE = 50_000
MAX_PENDING_BATCHES_PER_WORKER = 2
IN_MEMORY_SHARD_THRESHOLD = 32 * 1024 * 1024
TEMP_SPACE_OVERHEAD = 64 * 1024 * 1024
YES_VALUES = {"y", "yes", "д", "да"}
BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BASE58_MAP = {char: index for index, char in enumerate(BASE58_ALPHABET)}
XRP_BASE58_ALPHABET = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"
XRP_BASE58_MAP = {char: index for index, char in enumerate(XRP_BASE58_ALPHABET)}
BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_MAP = {char: index for index, char in enumerate(BECH32_CHARSET)}
HEX_CHARS = set("0123456789abcdefABCDEF")

README_CONTENT = """Конвертер address -> hash160

Как пользоваться:
1. Положите этот файл рядом с исполняемым файлом конвертера.
2. Откройте папку DATABASE.
3. Скопируйте в DATABASE свои текстовые файлы.
4. Поддерживаются расширения: .txt, .csv, .tsv, .log, .list, .lst, .dat.
5. Каждый адрес должен быть на отдельной строке.
6. Если в строке после адреса есть пробелы, табы, баланс или другой хвост, конвертер возьмёт только первый токен в строке.
7. После того как файлы готовы, снова запустите программу.
8. Программа покажет найденные файлы, число строк, оценку места и число worker-процессов.
9. На вопрос о старте ответьте yes/no или y/n.
10. На выходе будет создан файл db/DATABASE.hash160.bin рядом с программой.

Что поддерживается:
- EVM-совместимые адреса: 0x + 40 hex
- BTC/LTC/DOGE/DASH и другие совместимые base58check адреса с 20-байтным payload
- BTC/LTC bech32 только с 20-байтным witness program (например bc1q / ltc1q)
- BCH/eCash cashaddr с 20-байтным payload
- XRP classic, если внутри 20-байтный account id

Что не попадёт в .bin:
- Taproot и другие 32-байтные форматы
- m- / d- / s- и прочие нестандартные внутренние идентификаторы
- невалидные строки

Важно:
- Конвертация и финальный дедуп работают в несколько процессов.
- На первом этапе программа многопроцессно конвертирует адреса во временные shard-файлы.
- На втором этапе выполняется многопроцессный финальный дедуп этих shard-файлов.
- Результат .bin содержит подряд идущие 20-байтные записи без разделителей.
- Итоговый .bin и временные служебные файлы создаются в папке db.
- Если выходной db/DATABASE.hash160.bin уже существует, при новом импорте он будет перезаписан.
"""


@dataclass
class Stats:
    files_processed: int = 0
    lines_read: int = 0
    supported_candidates: int = 0
    converted: int = 0
    duplicates_removed: int = 0
    unique_written: int = 0
    skipped: int = 0


@dataclass
class FileScanInfo:
    path: Path
    size_bytes: int
    nonempty_lines: int


@dataclass
class ScanSummary:
    files: list[FileScanInfo]
    total_size_bytes: int
    total_nonempty_lines: int


@dataclass
class SpaceEstimate:
    estimated_output_bytes: int
    estimated_temp_bytes: int
    additional_work_bytes: int
    peak_total_bytes: int
    free_bytes: int


class WriterPool:
    def __init__(self) -> None:
        self._handles: dict[Path, object] = {}

    def write(self, path: Path, payload: bytes) -> None:
        handle = self._handles.get(path)
        if handle is None:
            path.parent.mkdir(parents=True, exist_ok=True)
            handle = path.open("ab")
            self._handles[path] = handle
        handle.write(payload)

    def close(self) -> None:
        for handle in self._handles.values():
            handle.close()
        self._handles.clear()


def print_stage(title: str) -> None:
    print()
    print("=" * 72)
    print(title)
    print("=" * 72)


def format_bytes(size: int) -> str:
    units = ["байт", "КБ", "МБ", "ГБ", "ТБ"]
    value = float(size)
    unit = units[0]
    for unit in units:
        if value < 1024 or unit == units[-1]:
            break
        value /= 1024
    if unit == "байт":
        return f"{int(value)} {unit}"
    return f"{value:.2f} {unit}"


def get_worker_count() -> int:
    cpu_count = os.cpu_count() or 1
    return min(18, max(1, cpu_count - 2))


def ensure_bootstrap_files() -> list[Path]:
    created_or_updated: list[Path] = []
    if not DATABASE_DIR.exists():
        DATABASE_DIR.mkdir(parents=True, exist_ok=True)
        created_or_updated.append(DATABASE_DIR)

    current_readme = README_PATH.read_text(encoding="utf-8") if README_PATH.exists() else None
    if current_readme != README_CONTENT:
        README_PATH.write_text(README_CONTENT, encoding="utf-8")
        created_or_updated.append(README_PATH)

    return created_or_updated


def collect_input_files() -> list[Path]:
    return sorted(
        path
        for path in DATABASE_DIR.iterdir()
        if path.is_file() and path.suffix.lower() in TEXT_EXTENSIONS
    )


def extract_address(line: str) -> str:
    stripped = line.strip()
    if not stripped:
        return ""
    return stripped.split()[0]


def scan_input_files(input_files: list[Path]) -> ScanSummary:
    infos: list[FileScanInfo] = []
    total_size_bytes = 0
    total_nonempty_lines = 0
    total_files = len(input_files)

    for index, file_path in enumerate(input_files, start=1):
        print(f"[Сканирование {index}/{total_files}] {file_path.name}")
        size_bytes = file_path.stat().st_size
        nonempty_lines = 0
        with file_path.open("r", encoding="utf-8", errors="ignore") as source:
            for line in source:
                if extract_address(line):
                    nonempty_lines += 1
        infos.append(FileScanInfo(file_path, size_bytes, nonempty_lines))
        total_size_bytes += size_bytes
        total_nonempty_lines += nonempty_lines

    return ScanSummary(infos, total_size_bytes, total_nonempty_lines)


def estimate_required_space(scan_summary: ScanSummary) -> SpaceEstimate:
    estimated_output_bytes = scan_summary.total_nonempty_lines * RECORD_SIZE
    estimated_temp_bytes = estimated_output_bytes * 2
    additional_work_bytes = estimated_output_bytes + estimated_temp_bytes + TEMP_SPACE_OVERHEAD
    peak_total_bytes = scan_summary.total_size_bytes + additional_work_bytes
    free_bytes = shutil.disk_usage(SCRIPT_DIR).free
    return SpaceEstimate(
        estimated_output_bytes=estimated_output_bytes,
        estimated_temp_bytes=estimated_temp_bytes,
        additional_work_bytes=additional_work_bytes,
        peak_total_bytes=peak_total_bytes,
        free_bytes=free_bytes,
    )


def print_preview(scan_summary: ScanSummary, space_estimate: SpaceEstimate, worker_count: int) -> None:
    print(f"Найдено текстовых файлов: {len(scan_summary.files)}")
    print(f"Worker-процессов будет использовано: {worker_count}")
    print()
    print("Список файлов:")
    for info in scan_summary.files:
        print(
            f"- {info.path.name} | размер: {format_bytes(info.size_bytes)} | "
            f"непустых строк: {info.nonempty_lines}"
        )

    print()
    print(f"Всего непустых строк во всех файлах: {scan_summary.total_nonempty_lines}")
    print(f"Суммарный размер входных файлов: {format_bytes(scan_summary.total_size_bytes)}")
    print(f"Оценка итогового .bin: {format_bytes(space_estimate.estimated_output_bytes)}")
    print(f"Оценка временных shard-файлов: {format_bytes(space_estimate.estimated_temp_bytes)}")
    print(f"Дополнительно нужно свободного места на время работы: {format_bytes(space_estimate.additional_work_bytes)}")
    print(f"Пиково на диске с учётом входных файлов: {format_bytes(space_estimate.peak_total_bytes)}")
    print(f"Свободно сейчас на диске назначения: {format_bytes(space_estimate.free_bytes)}")

    if OUTPUT_PATH.exists():
        print()
        print(f"Внимание: существующий файл будет перезаписан: {OUTPUT_PATH}")

    if space_estimate.free_bytes < space_estimate.additional_work_bytes:
        print()
        print("ВНИМАНИЕ: свободного места может не хватить для безопасной обработки.")


def confirm_import() -> bool:
    print()
    raw = input("Начать конвертацию? [y/N]: ").strip().casefold()
    return raw in YES_VALUES


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def convertbits(data: list[int], from_bits: int, to_bits: int, pad: bool) -> bytes | None:
    acc = 0
    bits = 0
    result: list[int] = []
    maxv = (1 << to_bits) - 1
    max_acc = (1 << (from_bits + to_bits - 1)) - 1

    for value in data:
        if value < 0 or value >> from_bits:
            return None
        acc = ((acc << from_bits) | value) & max_acc
        bits += from_bits
        while bits >= to_bits:
            bits -= to_bits
            result.append((acc >> bits) & maxv)

    if pad:
        if bits:
            result.append((acc << (to_bits - bits)) & maxv)
    elif bits >= from_bits or ((acc << (to_bits - bits)) & maxv):
        return None

    return bytes(result)


def decode_base58_payload(address: str, alphabet_map: dict[str, int], zero_char: str) -> bytes | None:
    number = 0
    for char in address:
        value = alphabet_map.get(char)
        if value is None:
            return None
        number = number * 58 + value

    decoded = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    leading_zeros = len(address) - len(address.lstrip(zero_char))
    full = (b"\x00" * leading_zeros) + decoded

    if len(full) < 5:
        return None

    body, checksum = full[:-4], full[-4:]
    if sha256d(body)[:4] != checksum:
        return None

    if len(body) == 21:
        return body[1:]
    if len(body) == 22:
        return body[2:]
    return None


def decode_cashaddr_hash160(address: str) -> bytes | None:
    body = address.split(":", 1)[-1].lower()
    if len(body) != 42 or body[0] not in {"q", "p"}:
        return None
    if any(char not in BECH32_MAP for char in body):
        return None

    values = [BECH32_MAP[char] for char in body]
    if len(values) <= 8:
        return None

    raw = convertbits(values[:-8], 5, 8, False)
    if raw is None or len(raw) < 2:
        return None

    version = raw[0]
    payload = raw[1:]
    if version & 0x80:
        return None
    if (version & 0x07) != 0:
        return None
    if len(payload) != RECORD_SIZE:
        return None
    return payload


def bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(char) >> 5 for char in hrp] + [0] + [ord(char) & 31 for char in hrp]


def bech32_polymod(values: list[int]) -> int:
    generator = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    checksum = 1
    for value in values:
        top = checksum >> 25
        checksum = ((checksum & 0x1FFFFFF) << 5) ^ value
        for index in range(5):
            if (top >> index) & 1:
                checksum ^= generator[index]
    return checksum


def decode_bech32_hash160(address: str) -> bytes | None:
    if not address:
        return None
    if address.lower() != address and address.upper() != address:
        return None

    normalized = address.lower()
    separator = normalized.rfind("1")
    if separator <= 0 or separator + 7 > len(normalized):
        return None

    hrp = normalized[:separator]
    if hrp not in {"bc", "ltc"}:
        return None

    data_part = normalized[separator + 1 :]
    if any(char not in BECH32_MAP for char in data_part):
        return None

    values = [BECH32_MAP[char] for char in data_part]
    if bech32_polymod(bech32_hrp_expand(hrp) + values) != 1:
        return None

    data = values[:-6]
    if not data:
        return None

    witness_version = data[0]
    if witness_version != 0:
        return None

    payload = convertbits(data[1:], 5, 8, False)
    if payload is None or len(payload) != RECORD_SIZE:
        return None
    return payload


def decode_evm_hash160(address: str) -> bytes | None:
    if not address.startswith("0x") or len(address) != 42:
        return None

    hex_part = address[2:]
    if any(char not in HEX_CHARS for char in hex_part):
        return None

    return bytes.fromhex(hex_part)


def looks_supported(address: str) -> bool:
    if address.startswith("0x") and len(address) == 42:
        return all(char in HEX_CHARS for char in address[2:])

    lowered = address.lower()
    if lowered.startswith(("m-", "d-", "s-")):
        return False
    if lowered.startswith(("bitcoincash:", "ecash:")):
        body = lowered.split(":", 1)[1]
        return bool(body) and body[0] in {"q", "p"}
    if lowered.startswith(("bc1", "ltc1")):
        return True
    if len(lowered) == 42 and lowered[0] in {"q", "p"} and all(char in BECH32_MAP for char in lowered):
        return True
    if address.startswith("r"):
        return all(char in XRP_BASE58_MAP for char in address)
    return 26 <= len(address) <= 35 and all(char in BASE58_MAP for char in address)


def address_to_hash160(address: str) -> bytes | None:
    lowered = address.lower()

    if lowered.startswith(("m-", "d-", "s-")):
        return None

    if address.startswith("0x"):
        return decode_evm_hash160(address)

    if lowered.startswith(("bitcoincash:", "ecash:")) or (
        len(lowered) == 42 and lowered[0] in {"q", "p"} and all(char in BECH32_MAP for char in lowered)
    ):
        return decode_cashaddr_hash160(address)

    if lowered.startswith(("bc1", "ltc1")):
        return decode_bech32_hash160(address)

    if address.startswith("r") and all(char in XRP_BASE58_MAP for char in address):
        payload = decode_base58_payload(address, XRP_BASE58_MAP, XRP_BASE58_ALPHABET[0])
        if payload is not None and len(payload) == RECORD_SIZE:
            return payload

    if 26 <= len(address) <= 35 and all(char in BASE58_MAP for char in address):
        payload = decode_base58_payload(address, BASE58_MAP, BASE58_ALPHABET[0])
        if payload is not None and len(payload) == RECORD_SIZE:
            return payload

    return None


def process_address_batch(addresses: list[str]) -> tuple[dict[int, bytes], int, int, int]:
    shard_buffers: dict[int, bytearray] = {}
    supported_candidates = 0
    converted = 0
    skipped = 0

    for address in addresses:
        if looks_supported(address):
            supported_candidates += 1

        hash160 = address_to_hash160(address)
        if hash160 is None:
            skipped += 1
            continue

        converted += 1
        shard_buffers.setdefault(hash160[0], bytearray()).extend(hash160)

    return {key: bytes(value) for key, value in shard_buffers.items()}, supported_candidates, converted, skipped


def make_work_dir() -> Path:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    work_dir = OUTPUT_DIR / f"_hash160_work_{uuid.uuid4().hex}"
    work_dir.mkdir(parents=True, exist_ok=True)
    return work_dir


def read_records(path: Path):
    with path.open("rb") as source:
        while True:
            chunk = source.read(RECORD_SIZE)
            if not chunk:
                return
            if len(chunk) != RECORD_SIZE:
                raise ValueError(f"Бинарный shard повреждён: {path}")
            yield chunk


def collect_conversion_results(
    pending_futures,
    writers: WriterPool,
    work_dir: Path,
    stats: Stats,
    shard_paths: set[Path],
    wait_for_all: bool,
):
    if not pending_futures:
        return pending_futures

    done, remaining = wait(
        pending_futures,
        return_when=ALL_COMPLETED if wait_for_all else FIRST_COMPLETED,
    )

    for future in done:
        shard_buffers, supported_candidates, converted, skipped = future.result()
        stats.supported_candidates += supported_candidates
        stats.converted += converted
        stats.skipped += skipped
        for shard_key, payload in shard_buffers.items():
            shard_path = work_dir / f"{shard_key:02x}.bin"
            writers.write(shard_path, payload)
            shard_paths.add(shard_path)

    return remaining


def convert_inputs_to_shards(
    input_files: list[Path],
    work_dir: Path,
    stats: Stats,
    worker_count: int,
) -> list[Path]:
    shard_paths: set[Path] = set()
    writers = WriterPool()
    max_pending = max(1, worker_count * MAX_PENDING_BATCHES_PER_WORKER)
    total_files = len(input_files)

    with ProcessPoolExecutor(max_workers=worker_count) as executor:
        try:
            for index, file_path in enumerate(input_files, start=1):
                print(f"[Конвертация {index}/{total_files}] Начат файл: {file_path.name}")
                file_line_count = 0
                pending_futures = set()
                batch: list[str] = []

                with file_path.open("r", encoding="utf-8", errors="ignore") as source:
                    for line in source:
                        stats.lines_read += 1
                        file_line_count += 1
                        address = extract_address(line)
                        if not address:
                            stats.skipped += 1
                            continue

                        batch.append(address)
                        if len(batch) >= ADDRESS_BATCH_SIZE:
                            pending_futures.add(executor.submit(process_address_batch, batch))
                            batch = []
                            if len(pending_futures) >= max_pending:
                                pending_futures = collect_conversion_results(
                                    pending_futures,
                                    writers,
                                    work_dir,
                                    stats,
                                    shard_paths,
                                    wait_for_all=False,
                                )

                if batch:
                    pending_futures.add(executor.submit(process_address_batch, batch))

                pending_futures = collect_conversion_results(
                    pending_futures,
                    writers,
                    work_dir,
                    stats,
                    shard_paths,
                    wait_for_all=True,
                )
                stats.files_processed += 1
                print(
                    f"[Конвертация {index}/{total_files}] Завершён файл: {file_path.name} | "
                    f"строк прочитано: {file_line_count} | конвертировано записей сейчас: {stats.converted}"
                )
        finally:
            writers.close()

    return sorted(shard_paths)


def partition_shard_file(shard_path: Path, next_level: int) -> list[Path]:
    children: set[Path] = set()
    writers = WriterPool()

    try:
        for record in read_records(shard_path):
            child_path = shard_path.with_name(f"{shard_path.stem}_{record[next_level]:02x}.bin")
            writers.write(child_path, record)
            children.add(child_path)
    finally:
        writers.close()

    shard_path.unlink(missing_ok=True)
    return sorted(children)


def dedupe_shard_recursive(shard_path: Path, level: int, output_handle) -> tuple[int, int]:
    shard_size = shard_path.stat().st_size
    if shard_size == 0:
        shard_path.unlink(missing_ok=True)
        return 0, 0

    if shard_size % RECORD_SIZE != 0:
        raise ValueError(f"Неверный размер shard-файла: {shard_path}")

    if shard_size <= IN_MEMORY_SHARD_THRESHOLD or level >= RECORD_SIZE - 1:
        seen: set[bytes] = set()
        unique_count = 0
        duplicate_count = 0
        for record in read_records(shard_path):
            if record in seen:
                duplicate_count += 1
                continue
            seen.add(record)
            output_handle.write(record)
            unique_count += 1
        shard_path.unlink(missing_ok=True)
        return unique_count, duplicate_count

    child_paths = partition_shard_file(shard_path, level + 1)
    unique_count = 0
    duplicate_count = 0
    for child_path in child_paths:
        child_unique, child_duplicates = dedupe_shard_recursive(child_path, level + 1, output_handle)
        unique_count += child_unique
        duplicate_count += child_duplicates
    return unique_count, duplicate_count


def dedupe_shard_worker(shard_path_str: str) -> tuple[str, int, int]:
    shard_path = Path(shard_path_str)
    unique_path = shard_path.with_name(f"{shard_path.stem}.unique.bin")
    with unique_path.open("wb") as output_handle:
        unique_count, duplicate_count = dedupe_shard_recursive(shard_path, 0, output_handle)
    return str(unique_path), unique_count, duplicate_count


def finalize_dedup(shard_paths: list[Path], work_dir: Path, stats: Stats, worker_count: int) -> None:
    unique_output_paths: list[Path] = []
    existing_shards = [path for path in shard_paths if path.exists()]
    total_shards = len(existing_shards)
    if not existing_shards:
        OUTPUT_PATH.write_bytes(b"")
        shutil.rmtree(work_dir, ignore_errors=True)
        return

    with ProcessPoolExecutor(max_workers=min(worker_count, total_shards)) as executor:
        future_to_name = {
            executor.submit(dedupe_shard_worker, str(shard_path)): shard_path.name
            for shard_path in existing_shards
        }
        pending_futures = set(future_to_name)
        completed = 0

        while pending_futures:
            done, pending_futures = wait(pending_futures, return_when=FIRST_COMPLETED)
            for future in done:
                completed += 1
                unique_output_path_str, unique_count, duplicate_count = future.result()
                unique_output_paths.append(Path(unique_output_path_str))
                stats.unique_written += unique_count
                stats.duplicates_removed += duplicate_count
                print(f"[Финальный дедуп {completed}/{total_shards}] Готов shard: {future_to_name[future]}")

    with OUTPUT_PATH.open("wb") as final_output:
        for unique_output_path in sorted(unique_output_paths):
            with unique_output_path.open("rb") as source:
                shutil.copyfileobj(source, final_output, length=1024 * 1024)
            unique_output_path.unlink(missing_ok=True)

    shutil.rmtree(work_dir, ignore_errors=True)


def print_summary(stats: Stats, worker_count: int) -> None:
    print(f"Worker-процессов использовано: {worker_count}")
    print(f"Обработано файлов: {stats.files_processed}")
    print(f"Прочитано строк: {stats.lines_read}")
    print(f"Похоже на поддерживаемые адреса: {stats.supported_candidates}")
    print(f"Успешно конвертировано записей: {stats.converted}")
    print(f"Удалено дублей на финальном дедупе: {stats.duplicates_removed}")
    print(f"Уникальных hash160 записано: {stats.unique_written}")
    print(f"Пропущено строк: {stats.skipped}")
    print(f"Выходной .bin файл: {OUTPUT_PATH}")
    print(f"Размер .bin файла: {format_bytes(OUTPUT_PATH.stat().st_size)}")


def format_runtime_error(error: Exception) -> str:
    return f"Ошибка: {error}"


def maybe_print_work_dir(work_dir: Path | None) -> None:
    if work_dir is not None and work_dir.exists():
        print(f"Временные shard-файлы оставлены здесь: {work_dir}")


def run() -> tuple[int, Path | None]:
    worker_count = get_worker_count()

    print_stage("ЭТАП 1/6 — ПОДГОТОВКА ОКРУЖЕНИЯ")
    created_or_updated = ensure_bootstrap_files()
    if created_or_updated:
        print("Созданы или обновлены служебные элементы:")
        for path in created_or_updated:
            print(f"- {path}")
    else:
        print("Структура уже подготовлена.")

    input_files = collect_input_files()
    if not input_files:
        print()
        print(f"Папка для входных файлов: {DATABASE_DIR}")
        print("Поддерживаются текстовые файлы: .txt, .csv, .tsv, .log, .list, .lst, .dat")
        print("Внутри пока нет подходящих файлов.")
        print(f"Инструкция лежит здесь: {README_PATH}")
        print("Положите файлы в папку DATABASE и запустите программу ещё раз.")
        return 0, None

    print_stage("ЭТАП 2/6 — СКАНИРОВАНИЕ ВХОДНЫХ ФАЙЛОВ")
    scan_summary = scan_input_files(input_files)

    print_stage("ЭТАП 3/6 — ПРЕДПРОСМОТР И ОЦЕНКА МЕСТА")
    space_estimate = estimate_required_space(scan_summary)
    print_preview(scan_summary, space_estimate, worker_count)

    if not confirm_import():
        print()
        print("Конвертация отменена пользователем.")
        return 0, None

    work_dir = make_work_dir()
    stats = Stats()

    print_stage("ЭТАП 4/6 — МНОГОПРОЦЕССНАЯ КОНВЕРТАЦИЯ В SHARD-ФАЙЛЫ")
    shard_paths = convert_inputs_to_shards(input_files, work_dir, stats, worker_count)

    print_stage("ЭТАП 5/6 — МНОГОПРОЦЕССНЫЙ ФИНАЛЬНЫЙ ДЕДУП")
    finalize_dedup(shard_paths, work_dir, stats, worker_count)

    print_stage("ЭТАП 6/6 — ИТОГОВАЯ СВОДКА")
    print_summary(stats, worker_count)
    return 0, work_dir


def main() -> int:
    work_dir: Path | None = None
    exit_code = 0
    try:
        exit_code, work_dir = run()
    except KeyboardInterrupt:
        print("\nОстановлено пользователем.")
        maybe_print_work_dir(work_dir)
        exit_code = 1
    except Exception as error:
        print(format_runtime_error(error))
        maybe_print_work_dir(work_dir)
        exit_code = 1
    finally:
        print()
        input("Нажмите Enter для выхода...")
    return exit_code


if __name__ == "__main__":
    multiprocessing.freeze_support()
    sys.exit(main())
