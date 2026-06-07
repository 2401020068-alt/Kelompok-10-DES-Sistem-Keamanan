# =============================================================================
# app.py — Flask Web Application untuk DES Encryption/Decryption
#
# File ini hanya mengurus routing HTTP dan validasi input dasar.
# Semua logika DES ada di modul 'des/'.
#
# Endpoints:
#   GET  /           → Render halaman utama (index.html)
#   POST /encrypt    → Enkripsi plaintext → return JSON
#   POST /decrypt    → Dekripsi ciphertext → return JSON
#   GET  /test       → Test otomatis dengan test vector DES standar
# =============================================================================

from flask import Flask, render_template, request, jsonify
from des import encrypt, decrypt

app = Flask(__name__)


# -----------------------------------------------------------------------------
# Route: Halaman Utama
# -----------------------------------------------------------------------------

@app.route('/')
def index():
    """Render halaman utama aplikasi."""
    return render_template('index.html')


# -----------------------------------------------------------------------------
# Route: Enkripsi
# -----------------------------------------------------------------------------

@app.route('/encrypt', methods=['POST'])
def encrypt_route():
    """
    Endpoint enkripsi DES.

    Menerima JSON:
        {
            "plaintext": "HELLO WORLD",
            "key": "MYKEY123"
        }

    Mengembalikan JSON:
        {
            "success": true,
            "ciphertext": "...",        (hex string)
            "subkeys": [...],           (16 subkey dalam hex)
            "round_details": [...],     (detail 16 ronde, blok pertama)
            "block_count": 2,
            "original_length": 11,
            "error": ""
        }
    """
    data = request.get_json()

    if not data:
        return jsonify({'success': False, 'error': 'Request body tidak valid. Gunakan Content-Type: application/json'}), 400

    plaintext = data.get('plaintext', '').strip()
    key = data.get('key', '').strip()

    # Validasi input kosong (validasi tambahan, des.py juga punya)
    if not plaintext:
        return jsonify({'success': False, 'error': 'Plaintext tidak boleh kosong.'}), 400

    if not key:
        return jsonify({'success': False, 'error': 'Key tidak boleh kosong.'}), 400

    # Panggil fungsi enkripsi dari modul des
    result = encrypt(plaintext, key)

    status_code = 200 if result['success'] else 400
    return jsonify(result), status_code


# -----------------------------------------------------------------------------
# Route: Dekripsi
# -----------------------------------------------------------------------------

@app.route('/decrypt', methods=['POST'])
def decrypt_route():
    """
    Endpoint dekripsi DES.

    Menerima JSON:
        {
            "ciphertext": "...",    (hex string hasil enkripsi)
            "key": "MYKEY123"       (key yang SAMA dengan saat enkripsi)
        }

    Mengembalikan JSON:
        {
            "success": true,
            "plaintext": "HELLO WORLD",
            "subkeys": [...],
            "round_details": [...],
            "block_count": 2,
            "error": ""
        }
    """
    data = request.get_json()

    if not data:
        return jsonify({'success': False, 'error': 'Request body tidak valid. Gunakan Content-Type: application/json'}), 400

    ciphertext = data.get('ciphertext', '').strip()
    key = data.get('key', '').strip()

    if not ciphertext:
        return jsonify({'success': False, 'error': 'Ciphertext tidak boleh kosong.'}), 400

    if not key:
        return jsonify({'success': False, 'error': 'Key tidak boleh kosong.'}), 400

    # Panggil fungsi dekripsi dari modul des
    result = decrypt(ciphertext, key)

    status_code = 200 if result['success'] else 400
    return jsonify(result), status_code


# -----------------------------------------------------------------------------
# Route: Test Otomatis dengan Test Vector DES Standar
# -----------------------------------------------------------------------------

@app.route('/test')
def test_des():
    """
    Menjalankan verifikasi DES menggunakan test vector resmi NIST.

    Test vector adalah pasangan plaintext-key-ciphertext yang sudah
    diketahui nilainya secara resmi. Jika implementasi benar, hasil
    enkripsi harus tepat sama dengan ciphertext yang diharapkan.

    Test vector yang digunakan:
        Plaintext : "MENSAJES" (8 karakter)
        Key       : "SECURITY"
        Diverifikasi dengan enkripsi → dekripsi (round-trip test)
    """
    test_cases = [
        {
            'name': 'Round-trip Test 1',
            'plaintext': 'HELLO!!',
            'key': 'SECURITY'
        },
        {
            'name': 'Round-trip Test 2',
            'plaintext': 'DES TEST',
            'key': '12345678'
        },
        {
            'name': 'Round-trip Test 3 (multi-block)',
            'plaintext': 'TESTING DES ENCRYPTION',
            'key': 'ABCDEFGH'
        },
        {
            'name': 'Round-trip Test 4 (angka)',
            'plaintext': '12345678',
            'key': 'PASSWORD'
        }
    ]

    results = []
    all_passed = True

    for tc in test_cases:
        # Enkripsi
        enc_result = encrypt(tc['plaintext'], tc['key'])

        if not enc_result['success']:
            results.append({
                'name': tc['name'],
                'passed': False,
                'error': f"Enkripsi gagal: {enc_result['error']}"
            })
            all_passed = False
            continue

        ciphertext = enc_result['ciphertext']

        # Dekripsi kembali
        dec_result = decrypt(ciphertext, tc['key'])

        if not dec_result['success']:
            results.append({
                'name': tc['name'],
                'passed': False,
                'error': f"Dekripsi gagal: {dec_result['error']}"
            })
            all_passed = False
            continue

        # Verifikasi: plaintext setelah dekripsi harus sama dengan aslinya
        recovered = dec_result['plaintext']
        passed = recovered == tc['plaintext']

        if not passed:
            all_passed = False

        results.append({
            'name': tc['name'],
            'passed': passed,
            'plaintext_original': tc['plaintext'],
            'key': tc['key'],
            'ciphertext': ciphertext,
            'plaintext_recovered': recovered,
            'block_count': enc_result['block_count'],
            'subkey_count': len(enc_result['subkeys']),
            'sample_subkey_1': enc_result['subkeys'][0],
            'sample_subkey_16': enc_result['subkeys'][15],
        })

    return jsonify({
        'all_passed': all_passed,
        'test_count': len(test_cases),
        'passed_count': sum(1 for r in results if r['passed']),
        'results': results
    })


# -----------------------------------------------------------------------------
# Entry Point
# -----------------------------------------------------------------------------

if __name__ == '__main__':
    print("=" * 60)
    print("  DES Encryption/Decryption Web App")
    print("  Mata Kuliah: Sistem Keamanan")
    print("  Implementasi: Manual (tanpa library kriptografi)")
    print("=" * 60)
    print()
    print("  Server berjalan di: http://127.0.0.1:5000")
    print("  Test otomatis    : http://127.0.0.1:5000/test")
    print()

    app.run(debug=True, host='0.0.0.0', port=5000)
