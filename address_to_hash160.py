from __future__ import annotations

import hashlib
import shutil
import sqlite3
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
BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BASE58_MAP = {char: index for index, char in enumerate(BASE58_ALPHABET)}
XRP_BASE58_ALPHABET = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"
XRP_BASE58_MAP = {char: index for index, char in enumerate(XRP_BASE58_ALPHABET)}
BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_MAP = {char: index for index, char in enumerate(BECH32_CHARSET)}
HEX_CHARS = set("0123456789abcdefABCDEF")
IMPORT_CONFIRMATION = "ИМПОРТИРОВАТЬ"
SQLITE_COMMIT_EVERY = 10_000
SQLITE_ESTIMATED_BYTES_PER_ROW = 128
SQLITE_ESTIMATED_BASE_OVERHEAD = 128 * 1024 * 1024

README_CONTENT = """Конвертер address -> hash160

Как пользоваться:
1. Положите этот файл рядом с исполняемым файлом конвертера.
2. Откройте папку DATABASE.
3. Скопируйте в DATABASE свои .txt файлы с адресами.
4. Каждый адрес должен быть на отдельной строке.
5. Если в строке после адреса есть пробелы, табы, баланс или другой хвост, конвертер возьмёт только первый токен в строке.
6. После того как файлы готовы, снова запустите программу.
7. Программа покажет:
   - какие .txt файлы найдены
   - сколько непустых строк найдено
   - примерную оценку требуемого места на диске
8. Чтобы начать обработку, введите слово ИМПОРТИРОВАТЬ.
9. На выходе будет создан файл db/DATABASE.hash160.bin рядом с программой.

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
- Дедупликация выполняется на диске через SQLite, а не в RAM.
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
    estimated_bin_bytes: int
    estimated_sqlite_bytes: int
    additional_work_bytes: int
    peak_total_bytes: int
    free_bytes: int


class SQLiteDeduper:
    label = "SQLite (дисковая дедупликация)"

    def __init__(self, database_path: Path) -> None:
        self.database_path = database_path
        self.connection = sqlite3.connect(database_path)
        self.connection.execute("PRAGMA journal_mode=DELETE")
        self.connection.execute("PRAGMA synchronous=NORMAL")
        self.connection.execute("PRAGMA temp_store=MEMORY")
        self.connection.execute("CREATE TABLE IF NOT EXISTS hashes (value BLOB PRIMARY KEY) WITHOUT ROWID")
        self.connection.commit()
        self.pending_operations = 0

    def add(self, value: bytes) -> bool:
        cursor = self.connection.execute("INSERT OR IGNORE INTO hashes(value) VALUES (?)", (value,))
        self.pending_operations += 1
        if self.pending_operations >= SQLITE_COMMIT_EVERY:
            self.connection.commit()
            self.pending_operations = 0
        return cursor.rowcount == 1

    def close(self, success: bool) -> None:
        try:
            if self.pending_operations:
                self.connection.commit()
                self.pending_operations = 0
        finally:
            self.connection.close()
        if success:
            try:
                self.database_path.unlink(missing_ok=True)
            except OSError:
                pass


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
    created: list[Path] = []
    if not DATABASE_DIR.exists():
        DATABASE_DIR.mkdir(parents=True, exist_ok=True)
        created.append(DATABASE_DIR)
    if not README_PATH.exists():
        README_PATH.write_text(README_CONTENT, encoding="utf-8")
        created.append(README_PATH)
    return created


def collect_input_files() -> list[Path]:
    return sorted(path for path in DATABASE_DIR.iterdir() if path.is_file() and path.suffix.lower() == ".txt")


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
    estimated_bin_bytes = scan_summary.total_nonempty_lines * 20
    estimated_sqlite_bytes = (
        scan_summary.total_nonempty_lines * SQLITE_ESTIMATED_BYTES_PER_ROW
    ) + SQLITE_ESTIMATED_BASE_OVERHEAD
    additional_work_bytes = estimated_bin_bytes + estimated_sqlite_bytes
    peak_total_bytes = scan_summary.total_size_bytes + additional_work_bytes
    free_bytes = shutil.disk_usage(OUTPUT_DIR).free
    return SpaceEstimate(
        estimated_bin_bytes=estimated_bin_bytes,
        estimated_sqlite_bytes=estimated_sqlite_bytes,
        additional_work_bytes=additional_work_bytes,
        peak_total_bytes=peak_total_bytes,
        free_bytes=free_bytes,
    )


def print_preview(scan_summary: ScanSummary, space_estimate: SpaceEstimate) -> None:
    print(f"Найдено .txt файлов: {len(scan_summary.files)}")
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
    print(f"Оценка размера итогового .bin: {format_bytes(space_estimate.estimated_bin_bytes)}")
    print(f"Оценка временной SQLite-базы: {format_bytes(space_estimate.estimated_sqlite_bytes)}")
    print(f"Дополнительно нужно свободного места на время работы: {format_bytes(space_estimate.additional_work_bytes)}")
    print(f"Пиково на диске с учётом входных файлов: {format_bytes(space_estimate.peak_total_bytes)}")
    print(f"Свободно сейчас в папке db: {format_bytes(space_estimate.free_bytes)}")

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
    return normalized in {
        IMPORT_CONFIRMATION.casefold(),
        "import",
        "1",
    }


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
    if len(payload) != 20:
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
    if payload is None or len(payload) != 20:
        return None
    return payload


def decode_ethereum_hash160(address: str) -> bytes | None:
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
        return decode_ethereum_hash160(address)

    if lowered.startswith(("bitcoincash:", "ecash:")) or (
        len(lowered) == 42 and lowered[0] in {"q", "p"} and all(char in BECH32_MAP for char in lowered)
    ):
        return decode_cashaddr_hash160(address)

    if lowered.startswith(("bc1", "ltc1")):
        return decode_bech32_hash160(address)

    if address.startswith("r") and all(char in XRP_BASE58_MAP for char in address):
        payload = decode_base58_payload(address, XRP_BASE58_MAP, XRP_BASE58_ALPHABET[0])
        if payload is not None and len(payload) == 20:
            return payload

    if 26 <= len(address) <= 35 and all(char in BASE58_MAP for char in address):
        payload = decode_base58_payload(address, BASE58_MAP, BASE58_ALPHABET[0])
        if payload is not None and len(payload) == 20:
            return payload

    return None


def make_sqlite_temp_path() -> Path:
    return OUTPUT_DIR / f"{OUTPUT_PATH.name}.{uuid.uuid4().hex}.dedupe.sqlite"


def cleanup_sqlite_sidecars(temp_db_path: Path | None) -> None:
    if temp_db_path is None:
        return
    candidates = [
        Path(f"{temp_db_path}-journal"),
        Path(f"{temp_db_path}-wal"),
        Path(f"{temp_db_path}-shm"),
    ]
    for candidate in candidates:
        try:
            candidate.unlink(missing_ok=True)
        except OSError:
            pass


def process_files(input_files: list[Path]) -> tuple[Stats, Path]:
    stats = Stats()
    temp_db_path = make_sqlite_temp_path()
    deduper = SQLiteDeduper(temp_db_path)
    success = False
    total_files = len(input_files)

    try:
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        with OUTPUT_PATH.open("wb") as binary_output:
            for index, file_path in enumerate(input_files, start=1):
                print(f"[Импорт {index}/{total_files}] Начат файл: {file_path.name}")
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
                        if not deduper.add(hash160):
                            stats.duplicates_removed += 1
                            continue

                        binary_output.write(hash160)
                        stats.unique_written += 1

                stats.files_processed += 1
                print(
                    f"[Импорт {index}/{total_files}] Завершён файл: {file_path.name} | "
                    f"строк прочитано: {file_line_count} | уникальных hash160 сейчас: {stats.unique_written}"
                )

        success = True
        return stats, temp_db_path
    finally:
        deduper.close(success)
        cleanup_sqlite_sidecars(temp_db_path)


def print_summary(stats: Stats) -> None:
    print(f"Обработано файлов: {stats.files_processed}")
    print(f"Прочитано строк: {stats.lines_read}")
    print(f"Похоже на поддерживаемые адреса: {stats.supported_candidates}")
    print(f"Успешно конвертировано в hash160: {stats.converted}")
    print(f"Удалено дублей: {stats.duplicates_removed}")
    print(f"Уникальных hash160 записано: {stats.unique_written}")
    print(f"Пропущено строк: {stats.skipped}")
    print(f"Выходной .bin файл: {OUTPUT_PATH}")
    print(f"Размер .bin файла: {format_bytes(OUTPUT_PATH.stat().st_size)}")


def format_runtime_error(error: Exception) -> str:
    if isinstance(error, sqlite3.Error):
        return f"Ошибка SQLite: {error}"
    return f"Ошибка: {error}"


def maybe_print_temp_db_path(temp_db_path: Path | None) -> None:
    if temp_db_path is not None and temp_db_path.exists():
        print(f"Временная SQLite база оставлена здесь: {temp_db_path}")
        journal_path = Path(f"{temp_db_path}-journal")
        wal_path = Path(f"{temp_db_path}-wal")
        shm_path = Path(f"{temp_db_path}-shm")
        if journal_path.exists():
            print(f"SQLite journal файл: {journal_path}")
        if wal_path.exists():
            print(f"SQLite WAL файл: {wal_path}")
        if shm_path.exists():
            print(f"SQLite SHM файл: {shm_path}")


def run() -> tuple[int, Path | None]:
    print_stage("ЭТАП 1/5 — ПОДГОТОВКА ОКРУЖЕНИЯ")
    created_paths = ensure_bootstrap_files()
    if created_paths:
        print("Созданы служебные элементы:")
        for path in created_paths:
            print(f"- {path}")
    else:
        print("Структура уже подготовлена.")

    input_files = collect_input_files()
    if not input_files:
        print()
        print(f"Папка для входных файлов: {DATABASE_DIR}")
        print("Внутри пока нет .txt файлов.")
        print(f"Инструкция лежит здесь: {README_PATH}")
        print(f"Результаты будут складываться сюда: {OUTPUT_DIR}")
        print("Положите .txt файлы в папку DATABASE и запустите программу ещё раз.")
        return 0, None

    print_stage("ЭТАП 2/5 — СКАНИРОВАНИЕ DATABASE")
    scan_summary = scan_input_files(input_files)

    print_stage("ЭТАП 3/5 — ПРЕДПРОСМОТР И ОЦЕНКА МЕСТА")
    space_estimate = estimate_required_space(scan_summary)
    print_preview(scan_summary, space_estimate)

    if not confirm_import():
        print()
        print("Импорт отменён пользователем.")
        return 0, None

    print_stage("ЭТАП 4/5 — ИМПОРТ И КОНВЕРТАЦИЯ")
    stats, temp_db_path = process_files(input_files)

    print_stage("ЭТАП 5/5 — ИТОГОВАЯ СВОДКА")
    print_summary(stats)
    return 0, temp_db_path


def main() -> int:
    temp_db_path: Path | None = None
    exit_code = 0
    try:
        exit_code, temp_db_path = run()
    except KeyboardInterrupt:
        print("\nОстановлено пользователем.")
        maybe_print_temp_db_path(temp_db_path)
        exit_code = 1
    except Exception as error:
        print(format_runtime_error(error))
        maybe_print_temp_db_path(temp_db_path)
        exit_code = 1
    finally:
        print()
        input("Нажмите Enter для выхода...")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
