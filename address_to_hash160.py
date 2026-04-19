from __future__ import annotations

import hashlib
import shutil
import sys
import uuid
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
IMPORT_CONFIRMATION = "ИМПОРТИРОВАТЬ"
IN_MEMORY_SHARD_THRESHOLD = 32 * 1024 * 1024
TEMP_SPACE_OVERHEAD = 64 * 1024 * 1024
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
8. Программа покажет найденные файлы, число строк и оценку требуемого места на диске.
9. Чтобы начать обработку, введите слово ИМПОРТИРОВАТЬ.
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
- На первом этапе программа потоково конвертирует адреса во временные бинарные shard-файлы.
- На втором этапе выполняется финальный потоковый дедуп этих shard-файлов.
- SQLite не используется.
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
    estimated_temp_bytes = estimated_output_bytes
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


def print_preview(scan_summary: ScanSummary, space_estimate: SpaceEstimate) -> None:
    print(f"Найдено текстовых файлов: {len(scan_summary.files)}")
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
    raw = input(
        f"Введите {IMPORT_CONFIRMATION} и нажмите Enter, чтобы начать импорт: "
    ).strip()
    normalized = raw.casefold()
    return normalized in {IMPORT_CONFIRMATION.casefold(), "import", "1"}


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


def convert_inputs_to_shards(input_files: list[Path], work_dir: Path, stats: Stats) -> list[Path]:
    shard_paths: set[Path] = set()
    writers = WriterPool()
    total_files = len(input_files)

    try:
        for index, file_path in enumerate(input_files, start=1):
            print(f"[Конвертация {index}/{total_files}] Начат файл: {file_path.name}")
            file_line_count = 0
            with file_path.open("r", encoding="utf-8", errors="ignore") as source:
                for line in source:
                    stats.lines_read += 1
                    file_line_count += 1
                    address = extract_address(line)
                    if not address:
                        stats.skipped += 1
                        continue

                    if looks_supported(address):
                        stats.supported_candidates += 1

                    hash160 = address_to_hash160(address)
                    if hash160 is None:
                        stats.skipped += 1
                        continue

                    stats.converted += 1
                    shard_path = work_dir / f"{hash160[0]:02x}.bin"
                    writers.write(shard_path, hash160)
                    shard_paths.add(shard_path)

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


def dedupe_shard_file(shard_path: Path, level: int, output_handle, stats: Stats) -> None:
    shard_size = shard_path.stat().st_size
    if shard_size == 0:
        shard_path.unlink(missing_ok=True)
        return

    if shard_size % RECORD_SIZE != 0:
        raise ValueError(f"Неверный размер shard-файла: {shard_path}")

    if shard_size <= IN_MEMORY_SHARD_THRESHOLD or level >= RECORD_SIZE - 1:
        seen: set[bytes] = set()
        for record in read_records(shard_path):
            if record in seen:
                stats.duplicates_removed += 1
                continue
            seen.add(record)
            output_handle.write(record)
            stats.unique_written += 1
        shard_path.unlink(missing_ok=True)
        return

    print(
        f"[Финальный дедуп] Shard {shard_path.name} слишком большой ({format_bytes(shard_size)}), "
        f"делю по байту #{level + 2}"
    )
    child_paths = partition_shard_file(shard_path, level + 1)
    for child_path in child_paths:
        dedupe_shard_file(child_path, level + 1, output_handle, stats)


def finalize_dedup(shard_paths: list[Path], work_dir: Path, stats: Stats) -> None:
    with OUTPUT_PATH.open("wb") as output_handle:
        total_shards = len(shard_paths)
        for index, shard_path in enumerate(shard_paths, start=1):
            if not shard_path.exists():
                continue
            print(f"[Финальный дедуп {index}/{total_shards}] Обрабатываю shard: {shard_path.name}")
            dedupe_shard_file(shard_path, 0, output_handle, stats)

    shutil.rmtree(work_dir, ignore_errors=True)


def print_summary(stats: Stats) -> None:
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
    print_preview(scan_summary, space_estimate)

    if not confirm_import():
        print()
        print("Импорт отменён пользователем.")
        return 0, None

    work_dir = make_work_dir()
    stats = Stats()

    print_stage("ЭТАП 4/6 — ПОТОКОВАЯ КОНВЕРТАЦИЯ В SHARD-ФАЙЛЫ")
    shard_paths = convert_inputs_to_shards(input_files, work_dir, stats)

    print_stage("ЭТАП 5/6 — ФИНАЛЬНЫЙ ПОТОКОВЫЙ ДЕДУП")
    finalize_dedup(shard_paths, work_dir, stats)

    print_stage("ЭТАП 6/6 — ИТОГОВАЯ СВОДКА")
    print_summary(stats)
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
    sys.exit(main())
