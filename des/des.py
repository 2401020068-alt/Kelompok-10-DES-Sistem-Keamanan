# =============================================================================
# des.py — Implementasi Manual Algoritma DES (Data Encryption Standard)
#
# File ini berisi SEMUA logika kriptografi DES, terbagi menjadi 3 bagian:
#
#   BAGIAN 1 — Key Schedule    : Generate 16 subkey dari master key
#   BAGIAN 2 — Fungsi Feistel  : Fungsi f(R, K) inti DES
#   BAGIAN 3 — Core DES        : Fungsi utama enkripsi & dekripsi per blok
#
# TIDAK ada import dari library kriptografi. Semua proses dikerjakan manual.
# =============================================================================

from des.tables import IP, FP, E, S_BOX, P, PC1, PC2, SHIFT_SCHEDULE
from des.utils import (
    string_to_bits, bits_to_string, bits_to_hex, hex_to_bits,
    permute, xor_bits, left_shift, pad_plaintext, split_blocks
)


# =============================================================================
# BAGIAN 1 — KEY SCHEDULE
# Menghasilkan 16 subkey (K1 sampai K16) dari master key 64-bit
# =============================================================================

def generate_subkeys(key_text):
    """
    Menghasilkan 16 subkey 48-bit dari master key 8 karakter (64 bit).

    Alur proses key schedule:
        1. Key 64 bit → terapkan PC1 → dapat 56 bit (buang 8 parity bit)
        2. Bagi menjadi C0 (28 bit kiri) dan D0 (28 bit kanan)
        3. Untuk setiap ronde i (1 sampai 16):
           a. Geser kiri Ci dan Di sesuai SHIFT_SCHEDULE[i-1]
           b. Gabungkan Ci + Di (56 bit)
           c. Terapkan PC2 → dapat subkey Ki (48 bit)
        4. Return list [K1, K2, ..., K16]

    Args:
        key_text (str): Key 8 karakter (64 bit)

    Returns:
        list[list[int]]: List 16 subkey, masing-masing 48 bit
        list[str]: List representasi hex tiap subkey (untuk ditampilkan di UI)
    """
    # Langkah 1: Konversi key ke bit
    key_bits = string_to_bits(key_text)  # 64 bit

    # Langkah 2: Terapkan PC1 — permutasi dan buang 8 parity bit
    # Hasil: 56 bit
    key_56 = permute(key_bits, PC1)

    # Langkah 3: Bagi menjadi dua bagian 28-bit
    C = key_56[:28]   # C0 — bagian kiri
    D = key_56[28:]   # D0 — bagian kanan

    subkeys = []       # Akan berisi K1 sampai K16
    subkeys_hex = []   # Representasi hex untuk ditampilkan

    # Langkah 4: Generate subkey untuk setiap ronde
    for round_num in range(16):
        # Langkah 4a: Geser kiri sirkular sesuai jadwal
        shift = SHIFT_SCHEDULE[round_num]
        C = left_shift(C, shift)
        D = left_shift(D, shift)

        # Langkah 4b: Gabungkan C dan D kembali (56 bit)
        CD = C + D

        # Langkah 4c: Terapkan PC2 — pilih 48 bit untuk subkey
        Ki = permute(CD, PC2)  # 48 bit

        subkeys.append(Ki)
        subkeys_hex.append(bits_to_hex(Ki))

    return subkeys, subkeys_hex


# =============================================================================
# BAGIAN 2 — FUNGSI FEISTEL
# Fungsi f(R, K): transformasi utama di setiap ronde DES
# =============================================================================

def expansion(R):
    """
    Langkah 1 fungsi f: Ekspansi R dari 32 bit menjadi 48 bit.

    Menggunakan tabel E. Beberapa bit di tepi setiap kelompok 4-bit
    diduplikasi sehingga 32 bit menjadi 48 bit.
    Tujuan: agar bisa di-XOR dengan subkey Ki yang juga 48 bit.

    Args:
        R (list[int]): Setengah kanan blok, 32 bit

    Returns:
        list[int]: R yang telah diperluas, 48 bit
    """
    return permute(R, E)


def substitution(xor_result):
    """
    Langkah 3 fungsi f: Substitusi menggunakan 8 S-Box.

    Input: 48 bit (hasil XOR ekspansi dengan subkey)
    Output: 32 bit

    Proses untuk setiap S-Box i (i = 0 sampai 7):
        1. Ambil 6 bit ke-i: bit_6 = xor_result[i*6 : i*6+6]
        2. Hitung baris: bit pertama dan bit terakhir dari bit_6
           baris = bit[0]*2 + bit[5]  (range 0-3)
        3. Hitung kolom: bit ke-2 sampai ke-5 dari bit_6
           kolom = bit[1]*8 + bit[2]*4 + bit[3]*2 + bit[4]  (range 0-15)
        4. Cari nilai: S_BOX[i][baris][kolom]
        5. Konversi nilai (0-15) ke 4 bit biner

    Args:
        xor_result (list[int]): 48 bit hasil XOR

    Returns:
        list[int]: 32 bit hasil substitusi
    """
    output = []

    for i in range(8):  # 8 S-Box
        # Ambil 6 bit untuk S-Box ke-i
        block_6 = xor_result[i * 6: i * 6 + 6]

        # Hitung indeks baris: bit pertama (MSB) dan bit terakhir (LSB)
        # Contoh: 101101 → baris = bit[0]*2 + bit[5] = 1*2 + 1 = 3
        row = block_6[0] * 2 + block_6[5]

        # Hitung indeks kolom: bit ke-2 sampai ke-5 (4 bit tengah)
        # Contoh: 101101 → col = 0*8 + 1*4 + 1*2 + 0 = 6
        col = (block_6[1] * 8 + block_6[2] * 4 +
               block_6[3] * 2 + block_6[4])

        # Ambil nilai dari S-Box (nilai antara 0-15)
        sbox_value = S_BOX[i][row][col]

        # Konversi nilai (0-15) menjadi 4 bit biner
        # Contoh: 13 → '1101' → [1, 1, 0, 1]
        four_bits = [int(b) for b in format(sbox_value, '04b')]
        output.extend(four_bits)

    return output  # 32 bit


def feistel_function(R, K):
    """
    Fungsi f(R, K) — Fungsi Feistel lengkap untuk satu ronde.

    Ini adalah inti dari setiap ronde DES. Prosesnya:
        1. E(R)      — Ekspansi: 32 bit → 48 bit
        2. XOR       — E(R) XOR K (subkey): 48 bit XOR 48 bit = 48 bit
        3. S-Box     — Substitusi non-linear: 48 bit → 32 bit
        4. P         — Permutasi akhir: 32 bit → 32 bit (diffusion)

    Properti penting:
        - Ekspansi dan P-Box memberikan DIFFUSION (satu bit input mempengaruhi banyak bit output)
        - S-Box memberikan CONFUSION (hubungan key-ciphertext yang kompleks)

    Args:
        R (list[int]): Setengah kanan blok, 32 bit
        K (list[int]): Subkey ronde ini, 48 bit

    Returns:
        list[int]: Output fungsi f, 32 bit
    """
    # Langkah 1: Ekspansi 32 → 48 bit
    R_expanded = expansion(R)           # 48 bit

    # Langkah 2: XOR dengan subkey Ki
    xor_result = xor_bits(R_expanded, K)  # 48 bit

    # Langkah 3: Substitusi melalui 8 S-Box
    sbox_output = substitution(xor_result)  # 32 bit

    # Langkah 4: Permutasi P-Box untuk diffusion
    f_output = permute(sbox_output, P)   # 32 bit

    return f_output


# =============================================================================
# BAGIAN 3 — CORE DES
# Enkripsi dan dekripsi satu blok 64-bit
# =============================================================================

def des_encrypt_block(plaintext_block, subkeys):
    """
    Mengenkripsi SATU blok 64-bit (8 karakter) menggunakan DES.

    Alur lengkap enkripsi DES:
        1. Konversi 8 karakter → 64 bit
        2. Terapkan IP (Initial Permutation)
        3. Bagi menjadi L0 (32 bit kiri) dan R0 (32 bit kanan)
        4. 16 ronde Feistel:
           L[i] = R[i-1]
           R[i] = L[i-1] XOR f(R[i-1], K[i])
        5. Gabungkan R16 + L16 (PERHATIAN: R di kiri, L di kanan — dibalik!)
        6. Terapkan FP (Final Permutation)
        7. Konversi 64 bit → hex string

    Args:
        plaintext_block (str): Tepat 8 karakter plaintext
        subkeys (list): List 16 subkey [K1, ..., K16]

    Returns:
        str: Ciphertext dalam format hex (16 karakter hex = 64 bit)
        list: Detail setiap ronde untuk ditampilkan di UI
    """
    # Langkah 1: Konversi teks ke bit
    bits = string_to_bits(plaintext_block)  # 64 bit

    # Langkah 2: Initial Permutation
    bits = permute(bits, IP)                # 64 bit (diurutkan ulang)

    # Langkah 3: Bagi menjadi dua bagian 32-bit
    L = bits[:32]   # Bagian kiri (Left)
    R = bits[32:]   # Bagian kanan (Right)

    # Langkah 4: 16 ronde Feistel
    round_details = []  # Simpan detail tiap ronde untuk UI

    for round_num in range(16):
        Ki = subkeys[round_num]  # Subkey ronde ini

        # Hitung f(R, Ki)
        f_result = feistel_function(R, Ki)

        # Simpan L lama sebelum diupdate
        L_old = L

        # Update L dan R sesuai skema Feistel
        L = R                        # L baru = R lama
        R = xor_bits(L_old, f_result)  # R baru = L lama XOR f(R lama, Ki)

        # Simpan detail ronde (dalam hex untuk keterbacaan)
        round_details.append({
            'round': round_num + 1,
            'L': bits_to_hex(L),
            'R': bits_to_hex(R),
            'key': bits_to_hex(Ki)
        })

    # Langkah 5: Gabungkan R16 + L16 (DIBALIK dari urutan normal!)
    # Ini adalah bagian yang sering membingungkan — R ada di KIRI
    combined = R + L  # Bukan L + R!

    # Langkah 6: Final Permutation (kebalikan dari IP)
    ciphertext_bits = permute(combined, FP)

    # Langkah 7: Konversi ke hex
    ciphertext_hex = bits_to_hex(ciphertext_bits)

    return ciphertext_hex, round_details


def des_decrypt_block(ciphertext_hex_block, subkeys):
    """
    Mendekripsi SATU blok 64-bit ciphertext menggunakan DES.

    Proses dekripsi DES IDENTIK dengan enkripsi, satu-satunya perbedaan:
        Urutan subkey DIBALIK: K16, K15, ..., K2, K1

    Hal ini dimungkinkan karena sifat matematis jaringan Feistel.

    Args:
        ciphertext_hex_block (str): 16 karakter hex (= 64 bit ciphertext)
        subkeys (list): List 16 subkey [K1, ..., K16]
                        (akan dibalik otomatis di dalam fungsi ini)

    Returns:
        str: Plaintext hasil dekripsi (8 karakter)
        list: Detail setiap ronde untuk ditampilkan di UI
    """
    # Langkah 1: Konversi hex ke bit
    bits = hex_to_bits(ciphertext_hex_block)  # 64 bit

    # Langkah 2: Initial Permutation (sama seperti enkripsi)
    bits = permute(bits, IP)

    # Langkah 3: Bagi menjadi dua bagian 32-bit
    L = bits[:32]
    R = bits[32:]

    # Langkah 4: 16 ronde Feistel dengan subkey DIBALIK
    # Enkripsi: K1, K2, ..., K16
    # Dekripsi: K16, K15, ..., K1
    reversed_subkeys = list(reversed(subkeys))

    round_details = []

    for round_num in range(16):
        Ki = reversed_subkeys[round_num]  # Subkey dibalik

        f_result = feistel_function(R, Ki)

        L_old = L
        L = R
        R = xor_bits(L_old, f_result)

        round_details.append({
            'round': round_num + 1,
            'L': bits_to_hex(L),
            'R': bits_to_hex(R),
            'key': bits_to_hex(Ki)
        })

    # Langkah 5: Gabungkan R16 + L16 (sama seperti enkripsi)
    combined = R + L

    # Langkah 6: Final Permutation
    plaintext_bits = permute(combined, FP)

    # Langkah 7: Konversi bit ke teks
    plaintext = bits_to_string(plaintext_bits)

    return plaintext, round_details


# =============================================================================
# FUNGSI PUBLIK — Enkripsi & Dekripsi Multi-Blok (Mode ECB)
# Ini yang dipanggil oleh app.py
# =============================================================================

def encrypt(plaintext, key):
    """
    Mengenkripsi teks dengan panjang sembarang menggunakan DES mode ECB.

    Mode ECB (Electronic Codebook): setiap blok 8 karakter dienkripsi
    secara INDEPENDEN menggunakan key yang sama.

    Batasan mode ECB: blok yang sama akan menghasilkan ciphertext yang sama.
    Untuk keamanan produksi gunakan mode CBC/CTR, tapi untuk pembelajaran
    ECB sudah cukup untuk memahami DES.

    Proses:
        1. Validasi panjang key (harus 8 karakter)
        2. Padding plaintext jadi kelipatan 8 karakter
        3. Pecah menjadi blok-blok 8 karakter
        4. Generate 16 subkey dari master key
        5. Enkripsi tiap blok → gabungkan hasil hex

    Args:
        plaintext (str): Teks yang akan dienkripsi (panjang bebas)
        key       (str): Kunci enkripsi, HARUS tepat 8 karakter

    Returns:
        dict: {
            'success'      : bool,
            'ciphertext'   : str (hex),
            'subkeys'      : list[str] (16 subkey dalam hex),
            'round_details': list[dict] (detail tiap ronde, blok pertama),
            'block_count'  : int,
            'error'        : str (kosong jika sukses)
        }
    """
    # Validasi key
    if len(key) != 8:
        return {
            'success': False,
            'error': f'Key harus tepat 8 karakter. Key Anda: {len(key)} karakter.'
        }

    if not plaintext:
        return {
            'success': False,
            'error': 'Plaintext tidak boleh kosong.'
        }

    # Generate 16 subkey
    subkeys, subkeys_hex = generate_subkeys(key)

    # Padding agar kelipatan 8 karakter
    padded_text = pad_plaintext(plaintext)

    # Pecah menjadi blok-blok 8 karakter
    blocks = split_blocks(padded_text, 8)

    # Enkripsi setiap blok
    all_ciphertext_hex = ''
    first_block_rounds = []  # Ambil detail ronde dari blok pertama saja

    for i, block in enumerate(blocks):
        cipher_hex, round_details = des_encrypt_block(block, subkeys)
        all_ciphertext_hex += cipher_hex

        if i == 0:
            first_block_rounds = round_details

    return {
        'success': True,
        'ciphertext': all_ciphertext_hex,
        'subkeys': subkeys_hex,
        'round_details': first_block_rounds,
        'block_count': len(blocks),
        'original_length': len(plaintext),
        'error': ''
    }


def decrypt(ciphertext_hex, key):
    """
    Mendekripsi ciphertext hex menggunakan DES mode ECB.

    Proses kebalikan dari encrypt(). Subkey digunakan dalam urutan terbalik.

    Args:
        ciphertext_hex (str): Ciphertext dalam format hex (hasil dari encrypt())
        key            (str): Kunci yang SAMA dengan yang digunakan saat enkripsi

    Returns:
        dict: {
            'success'      : bool,
            'plaintext'    : str,
            'subkeys'      : list[str],
            'round_details': list[dict],
            'block_count'  : int,
            'error'        : str
        }
    """
    # Validasi key
    if len(key) != 8:
        return {
            'success': False,
            'error': f'Key harus tepat 8 karakter. Key Anda: {len(key)} karakter.'
        }

    if not ciphertext_hex:
        return {
            'success': False,
            'error': 'Ciphertext tidak boleh kosong.'
        }

    # Bersihkan whitespace
    ciphertext_hex = ciphertext_hex.strip()

    # Validasi panjang ciphertext (harus kelipatan 16 karakter hex = 64 bit per blok)
    if len(ciphertext_hex) % 16 != 0:
        return {
            'success': False,
            'error': (f'Panjang ciphertext tidak valid ({len(ciphertext_hex)} karakter hex). '
                      f'Harus kelipatan 16 karakter hex.')
        }

    # Validasi karakter hex
    try:
        int(ciphertext_hex, 16)
    except ValueError:
        return {
            'success': False,
            'error': 'Ciphertext mengandung karakter non-hex. Pastikan hanya menggunakan 0-9 dan A-F.'
        }

    # Generate 16 subkey (sama dengan enkripsi, urutan dibalik di dalam des_decrypt_block)
    subkeys, subkeys_hex = generate_subkeys(key)

    # Pecah ciphertext hex menjadi blok-blok 16 karakter hex (= 64 bit)
    hex_blocks = split_blocks(ciphertext_hex, 16)

    # Dekripsi setiap blok
    all_plaintext = ''
    first_block_rounds = []

    for i, hex_block in enumerate(hex_blocks):
        plain_block, round_details = des_decrypt_block(hex_block, subkeys)
        all_plaintext += plain_block

        if i == 0:
            first_block_rounds = round_details

    # Hilangkan padding (spasi di belakang)
    all_plaintext = all_plaintext.rstrip(' ')

    return {
        'success': True,
        'plaintext': all_plaintext,
        'subkeys': subkeys_hex,
        'round_details': first_block_rounds,
        'block_count': len(hex_blocks),
        'error': ''
    }
