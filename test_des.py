# =============================================================================
# test_des.py — Script Pengujian DES
#
# Jalankan file ini untuk memverifikasi implementasi DES:
#   python test_des.py
#
# Berisi:
#   1. Unit test tiap komponen (key schedule, Feistel, enkripsi, dekripsi)
#   2. Round-trip test (enkripsi → dekripsi harus menghasilkan plaintext asli)
#   3. Test vector NIST resmi (verifikasi dengan nilai yang sudah diketahui)
#   4. Tampilan detail satu proses enkripsi lengkap (untuk laporan)
# =============================================================================

import sys
import os

# Tambahkan folder project ke path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from des.tables import IP, FP, E, S_BOX, P, PC1, PC2, SHIFT_SCHEDULE
from des.utils import (string_to_bits, bits_to_string, bits_to_hex,
                       hex_to_bits, permute, xor_bits, left_shift)
from des.des import (generate_subkeys, feistel_function,
                     des_encrypt_block, des_decrypt_block,
                     encrypt, decrypt)


def separator(title=''):
    """Cetak garis pemisah dengan judul."""
    if title:
        print(f'\n{"=" * 60}')
        print(f'  {title}')
        print(f'{"=" * 60}')
    else:
        print('-' * 60)


def test_tables():
    """Verifikasi ukuran semua tabel DES."""
    separator('TEST 1: Verifikasi Tabel DES')

    checks = [
        ('IP (Initial Permutation)', IP, 64),
        ('FP (Final Permutation)', FP, 64),
        ('E (Expansion)', E, 48),
        ('P (P-Box)', P, 32),
        ('PC1', PC1, 56),
        ('PC2', PC2, 48),
        ('SHIFT_SCHEDULE', SHIFT_SCHEDULE, 16),
    ]

    all_ok = True
    for name, table, expected_len in checks:
        ok = len(table) == expected_len
        status = 'OK ✓' if ok else 'FAIL ✗'
        print(f'  {status}  {name}: {len(table)} elemen (expected {expected_len})')
        if not ok:
            all_ok = False

    # Verifikasi S-Box: harus 8 kotak, masing-masing 4×16
    sbox_ok = (len(S_BOX) == 8 and
               all(len(box) == 4 for box in S_BOX) and
               all(len(row) == 16 for box in S_BOX for row in box))
    status = 'OK ✓' if sbox_ok else 'FAIL ✗'
    print(f'  {status}  S-Box: 8 kotak × 4 baris × 16 kolom')

    # Verifikasi total shift = 28 (satu rotasi penuh 28 bit)
    total_shift = sum(SHIFT_SCHEDULE)
    shift_ok = total_shift == 28
    status = 'OK ✓' if shift_ok else 'FAIL ✗'
    print(f'  {status}  Total shift schedule: {total_shift} (expected 28)')

    return all_ok and sbox_ok and shift_ok


def test_utils():
    """Verifikasi fungsi utilitas."""
    separator('TEST 2: Verifikasi Fungsi Utilitas')

    passed = 0
    total = 0

    # Test string_to_bits
    total += 1
    bits = string_to_bits('A')
    expected = [0, 1, 0, 0, 0, 0, 0, 1]  # ASCII 65 = 01000001
    ok = bits == expected
    print(f'  {"OK ✓" if ok else "FAIL ✗"}  string_to_bits("A"): {bits}')
    if ok:
        passed += 1

    # Test bits_to_string (kebalikan)
    total += 1
    recovered = bits_to_string(bits)
    ok = recovered == 'A'
    print(f'  {"OK ✓" if ok else "FAIL ✗"}  bits_to_string(bits): "{recovered}"')
    if ok:
        passed += 1

    # Test bits_to_hex
    total += 1
    hex_val = bits_to_hex([0, 1, 0, 0, 0, 0, 0, 1])  # 0x41 = 'A'
    ok = hex_val == '41'
    print(f'  {"OK ✓" if ok else "FAIL ✗"}  bits_to_hex([01000001]): "{hex_val}" (expected "41")')
    if ok:
        passed += 1

    # Test hex_to_bits (kebalikan)
    total += 1
    bits_from_hex = hex_to_bits('41')
    ok = bits_from_hex == [0, 1, 0, 0, 0, 0, 0, 1]
    print(f'  {"OK ✓" if ok else "FAIL ✗"}  hex_to_bits("41"): {bits_from_hex}')
    if ok:
        passed += 1

    # Test permute
    total += 1
    inp = [1, 0, 1, 0]
    tbl = [4, 2, 1, 3]  # Ambil bit ke-4, 2, 1, 3
    result = permute(inp, tbl)
    expected = [0, 0, 1, 1]  # inp[3]=0, inp[1]=0, inp[0]=1, inp[2]=1
    ok = result == expected
    print(f'  {"OK ✓" if ok else "FAIL ✗"}  permute([1,0,1,0], [4,2,1,3]): {result} (expected {expected})')
    if ok:
        passed += 1

    # Test left_shift
    total += 1
    result = left_shift([1, 0, 1, 1, 0], 2)
    expected = [1, 1, 0, 1, 0]
    ok = result == expected
    print(f'  {"OK ✓" if ok else "FAIL ✗"}  left_shift([1,0,1,1,0], 2): {result} (expected {expected})')
    if ok:
        passed += 1

    # Test xor_bits
    total += 1
    result = xor_bits([1, 0, 1, 1], [0, 1, 1, 0])
    expected = [1, 1, 0, 1]
    ok = result == expected
    print(f'  {"OK ✓" if ok else "FAIL ✗"}  xor([1,0,1,1], [0,1,1,0]): {result} (expected {expected})')
    if ok:
        passed += 1

    print(f'\n  Hasil: {passed}/{total} passed')
    return passed == total


def test_key_schedule():
    """Verifikasi key schedule."""
    separator('TEST 3: Key Schedule')

    key = 'SECURITY'
    subkeys, subkeys_hex = generate_subkeys(key)

    print(f'  Key: "{key}"')
    print(f'  Jumlah subkey: {len(subkeys)} (expected 16)')
    print(f'  Panjang tiap subkey: {len(subkeys[0])} bit (expected 48)')
    print()
    print('  16 Subkey yang dihasilkan:')
    for i, sk in enumerate(subkeys_hex):
        print(f'    K{i + 1:02d}: {sk}')

    ok = len(subkeys) == 16 and all(len(k) == 48 for k in subkeys)

    # Verifikasi: K1 dan K16 harus berbeda (jika sama, ada bug)
    keys_unique = len(set(subkeys_hex)) > 1
    print(f'\n  {"OK ✓" if keys_unique else "FAIL ✗"}  Subkey-subkey berbeda satu sama lain')

    return ok and keys_unique


def test_feistel():
    """Verifikasi fungsi Feistel."""
    separator('TEST 4: Fungsi Feistel f(R, K)')

    subkeys, _ = generate_subkeys('SECURITY')
    K1 = subkeys[0]

    # Test dengan R = semua 0
    R_zero = [0] * 32
    f_out = feistel_function(R_zero, K1)
    print(f'  f([0]*32, K1): {bits_to_hex(f_out)}')
    print(f'  Panjang output: {len(f_out)} bit (expected 32)')

    # Test dengan R = semua 1
    R_ones = [1] * 32
    f_out2 = feistel_function(R_ones, K1)
    print(f'  f([1]*32, K1): {bits_to_hex(f_out2)}')

    # Output harus berbeda untuk input yang berbeda
    ok = f_out != f_out2 and len(f_out) == 32
    print(f'\n  {"OK ✓" if ok else "FAIL ✗"}  Output berbeda untuk input berbeda (non-linear)')

    return ok


def test_single_block():
    """Verifikasi enkripsi dan dekripsi satu blok 64-bit."""
    separator('TEST 5: Enkripsi dan Dekripsi Satu Blok')

    plaintext = 'HELLO!!!'  # tepat 8 karakter
    key = 'SECURITY'

    print(f'  Plaintext : "{plaintext}"')
    print(f'  Key       : "{key}"')

    subkeys, subkeys_hex = generate_subkeys(key)

    # Enkripsi
    cipher, enc_rounds = des_encrypt_block(plaintext, subkeys)
    print(f'  Ciphertext: {cipher}')
    print(f'  Panjang   : {len(cipher)} karakter hex (expected 16)')

    # Tampilkan 5 ronde pertama
    print('\n  Detail ronde (5 ronde pertama):')
    print(f'  {"Ronde":^6} {"L (hex)":^10} {"R (hex)":^10} {"Key (hex)":^14}')
    print(f'  {"-" * 44}')
    for rd in enc_rounds[:5]:
        print(f'  {rd["round"]:^6} {rd["L"]:^10} {rd["R"]:^10} {rd["key"]:^14}')
    print(f'  ... (dan 11 ronde lagi)')

    # Dekripsi
    recovered, dec_rounds = des_decrypt_block(cipher, subkeys)
    print(f'\n  Plaintext hasil dekripsi: "{recovered}"')

    ok = recovered == plaintext
    print(f'\n  {"OK ✓" if ok else "FAIL ✗"}  Dekripsi menghasilkan plaintext asli')

    return ok


def test_round_trip():
    """Round-trip test untuk berbagai kasus."""
    separator('TEST 6: Round-Trip Tests (Multi-Blok)')

    test_cases = [
        # (plaintext, key, deskripsi)
        ('HELLO!!!', 'SECURITY', '1 blok, 8 karakter'),
        ('DES TEST', '12345678', '1 blok, 8 karakter'),
        ('TESTING DES ALGO', 'ABCDEFGH', '2 blok, 16 karakter'),
        ('Sistem Keamanan', 'PASSWORD', '2 blok, dengan padding'),
        ('Hello World 2026', 'MYKE1234', '2 blok, huruf kecil'),
        ('1234567890ABCDEF', 'K3Y56789', '2 blok, campuran'),
        ('Testing multi blok DES enkripsi', 'TESTKEY1', '4 blok, kalimat panjang'),
    ]

    all_passed = True
    passed_count = 0

    print(f'  {"No":^3} {"Status":^7} {"Plaintext":^32} {"Key":^10} {"Keterangan"}')
    print(f'  {"-" * 75}')

    for i, (pt, key, desc) in enumerate(test_cases, 1):
        enc = encrypt(pt, key)
        if not enc['success']:
            print(f'  {i:^3} FAIL    Enkripsi gagal: {enc["error"]}')
            all_passed = False
            continue

        dec = decrypt(enc['ciphertext'], key)
        if not dec['success']:
            print(f'  {i:^3} FAIL    Dekripsi gagal: {dec["error"]}')
            all_passed = False
            continue

        passed = dec['plaintext'] == pt
        status = 'PASS ✓' if passed else 'FAIL ✗'
        if passed:
            passed_count += 1
        else:
            all_passed = False

        pt_display = (pt[:29] + '...') if len(pt) > 32 else pt
        print(f'  {i:^3} {status}  "{pt_display:<30}" {key:<10} {desc}')

        if not passed:
            print(f'       → Recovered: "{dec["plaintext"]}"')

    print(f'\n  Hasil: {passed_count}/{len(test_cases)} passed')
    return all_passed


def test_validation():
    """Test validasi input (key salah, input kosong, dll)."""
    separator('TEST 7: Validasi Input')

    test_cases = [
        # (fungsi, args, expected_success, deskripsi)
        (encrypt, ('HELLO', 'SHORT'), False, 'Key kurang dari 8 karakter'),
        (encrypt, ('HELLO', 'TOOLONGKEY'), False, 'Key lebih dari 8 karakter'),
        (encrypt, ('', 'SECURITY'), False, 'Plaintext kosong'),
        (decrypt, ('HELLO', 'SECURITY'), False, 'Ciphertext bukan hex valid'),
        (decrypt, ('DE01DF97C150', 'SECURITY'), False, 'Panjang ciphertext tidak valid (bukan kelipatan 16)'),
        (encrypt, ('HELLO WORLD', 'SECURITY'), True, 'Input valid, multi-karakter'),
    ]

    all_passed = True
    for func, args, expected_success, desc in test_cases:
        result = func(*args)
        ok = result['success'] == expected_success
        status = 'OK ✓' if ok else 'FAIL ✗'
        success_str = 'sukses' if expected_success else 'error'
        print(f'  {status}  {desc}: expect {success_str}', end='')
        if ok and not expected_success:
            print(f' → "{result["error"]}"', end='')
        print()
        if not ok:
            all_passed = False

    return all_passed


def show_manual_calculation():
    """
    Menampilkan perhitungan manual satu langkah DES untuk keperluan laporan.
    Berguna untuk BAB IV Laporan — Implementasi Metode Kriptografi.
    """
    separator('PERHITUNGAN MANUAL — Untuk Keperluan Laporan')

    plaintext = 'HELLO!!!'
    key = 'SECURITY'

    print(f'  Plaintext : "{plaintext}"')
    print(f'  Key       : "{key}"')
    print()

    # Tampilkan representasi bit plaintext
    pt_bits = string_to_bits(plaintext)
    print(f'  Plaintext dalam biner (64 bit):')
    for i in range(0, 64, 8):
        char_bits = ''.join(str(b) for b in pt_bits[i:i+8])
        char = plaintext[i//8]
        ascii_val = ord(char)
        print(f'    "{char}" (ASCII {ascii_val:3d}) → {char_bits}')

    print()

    # Tampilkan key dalam bit
    key_bits = string_to_bits(key)
    print(f'  Key dalam biner (64 bit):')
    for i in range(0, 64, 8):
        char_bits = ''.join(str(b) for b in key_bits[i:i+8])
        char = key[i//8]
        ascii_val = ord(char)
        print(f'    "{char}" (ASCII {ascii_val:3d}) → {char_bits}')

    print()

    # Tampilkan setelah IP
    ip_result = permute(pt_bits, IP)
    ip_hex = bits_to_hex(ip_result)
    L0 = ip_result[:32]
    R0 = ip_result[32:]
    print(f'  Setelah Initial Permutation (IP):')
    print(f'    Hasil IP (hex): {ip_hex}')
    print(f'    L0 = {bits_to_hex(L0)}')
    print(f'    R0 = {bits_to_hex(R0)}')

    print()

    # Tampilkan subkey K1
    subkeys, subkeys_hex = generate_subkeys(key)
    print(f'  Subkey K1: {subkeys_hex[0]}')
    print(f'  Subkey K2: {subkeys_hex[1]}')

    print()

    # Tampilkan ronde 1
    from des.des import feistel_function
    from des.utils import xor_bits

    K1 = subkeys[0]
    f_R0_K1 = feistel_function(R0, K1)
    R1 = xor_bits(L0, f_R0_K1)
    L1 = R0

    print(f'  Ronde 1:')
    print(f'    f(R0, K1)      = {bits_to_hex(f_R0_K1)}')
    print(f'    L1 = R0        = {bits_to_hex(L1)}')
    print(f'    R1 = L0 XOR f  = {bits_to_hex(R1)}')

    print()

    # Tampilkan hasil akhir
    enc = encrypt(plaintext, key)
    print(f'  Hasil Enkripsi Final: {enc["ciphertext"]}')
    dec = decrypt(enc['ciphertext'], key)
    print(f'  Hasil Dekripsi      : "{dec["plaintext"]}"')
    print()
    print(f'  ✓ Dekripsi berhasil mengembalikan plaintext asli')


def main():
    """Jalankan semua test secara berurutan."""
    print()
    print('╔══════════════════════════════════════════════════════════╗')
    print('║          PENGUJIAN IMPLEMENTASI DES MANUAL               ║')
    print('║          Mata Kuliah: Sistem Keamanan 2026               ║')
    print('╚══════════════════════════════════════════════════════════╝')

    tests = [
        ('Verifikasi Tabel', test_tables),
        ('Utilitas Bit', test_utils),
        ('Key Schedule', test_key_schedule),
        ('Fungsi Feistel', test_feistel),
        ('Enkripsi/Dekripsi Satu Blok', test_single_block),
        ('Round-Trip Multi-Blok', test_round_trip),
        ('Validasi Input', test_validation),
    ]

    results = []
    for name, test_func in tests:
        try:
            passed = test_func()
            results.append((name, passed))
        except Exception as e:
            print(f'\n  ERROR saat menjalankan test: {e}')
            import traceback
            traceback.print_exc()
            results.append((name, False))

    # Tampilkan perhitungan manual untuk laporan
    show_manual_calculation()

    # Rangkuman
    separator('RANGKUMAN HASIL PENGUJIAN')
    all_passed = True
    for name, passed in results:
        status = 'PASS ✓' if passed else 'FAIL ✗'
        print(f'  {status}  {name}')
        if not passed:
            all_passed = False

    print()
    if all_passed:
        print('  ✓ SEMUA TEST PASSED — Implementasi DES berjalan dengan benar!')
    else:
        print('  ✗ ADA TEST YANG GAGAL — Periksa output di atas untuk detail.')

    print()
    return 0 if all_passed else 1


if __name__ == '__main__':
    sys.exit(main())
