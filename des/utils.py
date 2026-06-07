# =============================================================================
# utils.py — Fungsi-fungsi pembantu untuk manipulasi bit
#
# Berisi fungsi utilitas yang digunakan di seluruh proses DES.
# Semua fungsi bekerja pada level bit — tidak ada library kriptografi.
# =============================================================================


def string_to_bits(text):
    """
    Mengubah string teks menjadi list bit (0 dan 1).

    Setiap karakter dikonversi ke kode ASCII-nya (0-255),
    lalu dinyatakan sebagai 8 bit biner.

    Contoh:
        'A' → ASCII 65 → 0b01000001 → [0,1,0,0,0,0,0,1]
        'Hi' → [0,1,0,0,1,0,0,0, 0,1,1,0,1,0,0,1]

    Args:
        text (str): String input

    Returns:
        list[int]: List bit (0 atau 1), panjang = len(text) × 8
    """
    bits = []
    for char in text:
        # ord() → kode ASCII, format '08b' → biner 8 digit
        byte_bits = format(ord(char), '08b')
        bits.extend([int(b) for b in byte_bits])
    return bits


def bits_to_string(bits):
    """
    Mengubah list bit kembali menjadi string teks.

    Kebalikan dari string_to_bits(). Setiap 8 bit dikonversi
    menjadi satu karakter ASCII.

    Args:
        bits (list[int]): List bit, panjang harus kelipatan 8

    Returns:
        str: String hasil konversi
    """
    text = ''
    # Proses setiap 8 bit (1 byte) sekaligus
    for i in range(0, len(bits), 8):
        byte = bits[i:i + 8]
        # Ubah list bit ke string biner, lalu ke integer, lalu ke karakter
        char_code = int(''.join(str(b) for b in byte), 2)
        text += chr(char_code)
    return text


def bits_to_hex(bits):
    """
    Mengubah list bit menjadi string heksadesimal.

    Digunakan untuk menampilkan hasil enkripsi dalam format yang mudah dibaca.
    Setiap 4 bit = 1 digit hex.

    Contoh:
        [0,1,0,0, 1,1,0,1] → '4D'

    Args:
        bits (list[int]): List bit, panjang harus kelipatan 4

    Returns:
        str: String hex huruf kapital, tanpa prefix '0x'
    """
    hex_str = ''
    for i in range(0, len(bits), 4):
        nibble = bits[i:i + 4]
        # Konversi 4 bit ke nilai desimal, lalu ke hex
        hex_str += format(int(''.join(str(b) for b in nibble), 2), 'X')
    return hex_str


def hex_to_bits(hex_str):
    """
    Mengubah string heksadesimal menjadi list bit.

    Kebalikan dari bits_to_hex(). Setiap karakter hex = 4 bit.

    Contoh:
        '4D' → [0,1,0,0, 1,1,0,1]

    Args:
        hex_str (str): String heksadesimal (dengan atau tanpa '0x')

    Returns:
        list[int]: List bit
    """
    # Hapus prefix '0x' jika ada, lalu konversi
    hex_str = hex_str.replace('0x', '').replace('0X', '').strip()
    bits = []
    for char in hex_str:
        # Setiap karakter hex → nilai integer → 4 bit biner
        nibble_bits = format(int(char, 16), '04b')
        bits.extend([int(b) for b in nibble_bits])
    return bits


def permute(bits, table):
    """
    Menerapkan tabel permutasi pada list bit.

    Ini adalah fungsi INTI yang digunakan untuk semua permutasi DES:
    IP, FP, E (expansion), P (P-Box), PC1, PC2.

    Cara kerja:
        Setiap elemen di 'table' adalah nomor posisi bit di input (1-indexed).
        Output[i] = Input[table[i] - 1]  (dikurangi 1 karena Python 0-indexed)

    Contoh (sederhana):
        bits  = [1, 0, 1, 1]
        table = [3, 1, 4, 2]
        output = [bits[2], bits[0], bits[3], bits[1]] = [1, 1, 1, 0]

    Args:
        bits  (list[int]): List bit input
        table (list[int]): Tabel permutasi (1-indexed)

    Returns:
        list[int]: List bit setelah permutasi, panjang = len(table)
    """
    return [bits[position - 1] for position in table]


def xor_bits(bits_a, bits_b):
    """
    Operasi XOR bit-per-bit antara dua list bit yang sama panjang.

    XOR (exclusive OR):
        0 XOR 0 = 0
        0 XOR 1 = 1
        1 XOR 0 = 1
        1 XOR 1 = 0

    Digunakan di:
        - Proses Feistel: R_i = L_{i-1} XOR f(R_{i-1}, K_i)
        - Fungsi f: output ekspansi XOR subkey

    Args:
        bits_a (list[int]): List bit pertama
        bits_b (list[int]): List bit kedua, harus sama panjang dengan bits_a

    Returns:
        list[int]: Hasil XOR bit-per-bit
    """
    return [a ^ b for a, b in zip(bits_a, bits_b)]


def left_shift(bits, n):
    """
    Menggeser list bit ke kiri sebanyak n posisi secara sirkular (circular shift).

    Bit yang 'keluar' di sebelah kiri dimasukkan kembali dari sebelah kanan.
    Digunakan dalam key schedule untuk menggeser C dan D tiap ronde.

    Contoh:
        bits = [1, 0, 1, 1, 0]
        n = 2
        result = [1, 1, 0, 1, 0]  (dua bit kiri dipindah ke kanan)

    Args:
        bits (list[int]): List bit yang akan digeser
        n    (int): Jumlah posisi geser ke kiri

    Returns:
        list[int]: List bit setelah digeser sirkular
    """
    return bits[n:] + bits[:n]


def pad_plaintext(text):
    """
    Menambahkan padding pada plaintext agar panjangnya kelipatan 8 karakter.

    DES bekerja pada blok 64-bit = 8 karakter. Jika teks tidak kelipatan 8,
    ditambahkan karakter spasi ' ' di akhir.

    Contoh:
        'HELLO'    → 'HELLO   ' (ditambah 3 spasi)
        'HELLOWORLD' → 'HELLOWORLD      ' (ditambah 6 spasi ke kelipatan 16)

    Args:
        text (str): Teks asli

    Returns:
        str: Teks setelah padding, panjang kelipatan 8
    """
    remainder = len(text) % 8
    if remainder != 0:
        # Tambah spasi sampai panjang jadi kelipatan 8
        text += ' ' * (8 - remainder)
    return text


def split_blocks(text, block_size=8):
    """
    Memecah teks menjadi blok-blok dengan ukuran tertentu.

    DES memproses data per blok 8 karakter (64 bit).
    Mode yang kita gunakan adalah ECB (Electronic Codebook) —
    setiap blok dienkripsi secara independen.

    Contoh:
        'HELLOWORLD      ' → ['HELLOWOR', 'LD      ']

    Args:
        text       (str): Teks yang sudah di-padding
        block_size (int): Ukuran blok dalam karakter (default 8 untuk DES)

    Returns:
        list[str]: List string, masing-masing sepanjang block_size karakter
    """
    return [text[i:i + block_size] for i in range(0, len(text), block_size)]
