import os, sys, time, base64, sqlite3, tempfile, unittest, threading
os.environ.setdefault('NOT_MY_KEY', 'test_key_for_unit_tests_only_1234')
sys.path.insert(0, os.path.dirname(__file__))
import main

def make_temp_db():
    fd, path = tempfile.mkstemp(suffix='.db')
    os.close(fd)
    return path

class _DBMixin:
    def setUp(self):
        self.temp_db = make_temp_db()
        self._orig_db = main.DB_FILE
        main.DB_FILE = self.temp_db
    def tearDown(self):
        main.DB_FILE = self._orig_db
        if os.path.exists(self.temp_db):
            os.remove(self.temp_db)

class TestAESEncryption(unittest.TestCase):
    def test_encrypt_returns_bytes(self):
        self.assertIsInstance(main.encrypt_pem('hello'), bytes)
    def test_decrypt_round_trip(self):
        pem = main.key_to_pem(main.generate_rsa_key())
        self.assertEqual(main.decrypt_pem(main.encrypt_pem(pem)), pem)
    def test_encrypted_not_plaintext(self):
        pem = main.key_to_pem(main.generate_rsa_key())
        self.assertFalse(main.encrypt_pem(pem).startswith(b'-----BEGIN'))
    def test_different_ivs(self):
        b1 = main.encrypt_pem('same')
        b2 = main.encrypt_pem('same')
        self.assertNotEqual(b1[:16], b2[:16])
    def test_decrypt_bytes_input(self):
        blob = main.encrypt_pem('test')
        self.assertEqual(main.decrypt_pem(bytes(blob)), 'test')

class TestAESWithDB(_DBMixin, unittest.TestCase):
    def test_stored_key_is_encrypted(self):
        main.init_db()
        main.save_key_to_db(main.generate_rsa_key(), int(time.time()) + 3600)
        conn = sqlite3.connect(self.temp_db)
        row = conn.execute('SELECT key FROM keys LIMIT 1').fetchone()
        conn.close()
        raw = row[0] if isinstance(row[0], bytes) else row[0].encode()
        self.assertFalse(raw.startswith(b'-----BEGIN'))
    def test_get_valid_decrypts(self):
        main.init_db()
        k = main.generate_rsa_key()
        main.save_key_to_db(k, int(time.time()) + 3600)
        kid, loaded = main.get_valid_key()
        self.assertEqual(k.public_key().public_numbers().n, loaded.public_key().public_numbers().n)

class TestDatabase(_DBMixin, unittest.TestCase):
    def test_creates_keys_table(self):
        main.init_db()
        conn = sqlite3.connect(self.temp_db)
        r = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='keys'").fetchall()
        conn.close()
        self.assertEqual(len(r), 1)
    def test_creates_users_table(self):
        main.init_db()
        conn = sqlite3.connect(self.temp_db)
        r = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='users'").fetchall()
        conn.close()
        self.assertEqual(len(r), 1)
    def test_creates_auth_logs_table(self):
        main.init_db()
        conn = sqlite3.connect(self.temp_db)
        r = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='auth_logs'").fetchall()
        conn.close()
        self.assertEqual(len(r), 1)
    def test_init_idempotent(self):
        main.init_db()
        main.init_db()
    def test_save_and_get_valid(self):
        main.init_db()
        main.save_key_to_db(main.generate_rsa_key(), int(time.time()) + 3600)
        self.assertIsNotNone(main.get_valid_key())
    def test_save_and_get_expired(self):
        main.init_db()
        main.save_key_to_db(main.generate_rsa_key(), int(time.time()) - 3600)
        self.assertIsNotNone(main.get_expired_key())
    def test_get_valid_empty(self):
        main.init_db()
        self.assertIsNone(main.get_valid_key())
    def test_get_expired_empty(self):
        main.init_db()
        self.assertIsNone(main.get_expired_key())
    def test_get_all_valid(self):
        main.init_db()
        main.setup_keys()
        self.assertGreaterEqual(len(main.get_all_valid_keys()), 1)
    def test_db_file_created(self):
        main.init_db()
        self.assertTrue(os.path.exists(self.temp_db))

class TestKeyConversion(unittest.TestCase):
    def test_round_trip(self):
        k = main.generate_rsa_key()
        pem = main.key_to_pem(k)
        self.assertIn('BEGIN RSA PRIVATE KEY', pem)
        self.assertEqual(k.public_key().public_numbers().n, main.pem_to_key(pem).public_key().public_numbers().n)
    def test_pem_bytes_input(self):
        k = main.generate_rsa_key()
        self.assertIsNotNone(main.pem_to_key(main.key_to_pem(k).encode()))
    def test_jwk_fields(self):
        jwk = main.private_key_to_jwk(1, main.generate_rsa_key())
        for f in ['kty','use','kid','alg','n','e']: self.assertIn(f, jwk)
    def test_jwk_kty_rsa(self):
        self.assertEqual(main.private_key_to_jwk(1, main.generate_rsa_key())['kty'], 'RSA')
    def test_jwk_use_sig(self):
        self.assertEqual(main.private_key_to_jwk(1, main.generate_rsa_key())['use'], 'sig')
    def test_jwk_kid_str(self):
        self.assertEqual(main.private_key_to_jwk(42, main.generate_rsa_key())['kid'], '42')
    def test_base64url_65537(self):
        self.assertEqual(main.int_to_base64url(65537), 'AQAB')
    def test_base64url_no_padding(self):
        self.assertNotIn('=', main.int_to_base64url(65537))
    def test_unique_keys(self):
        k1, k2 = main.generate_rsa_key(), main.generate_rsa_key()
        self.assertNotEqual(k1.public_key().public_numbers().n, k2.public_key().public_numbers().n)

class TestRegisterEndpoint(_DBMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        main.app.config['TESTING'] = True
        self.client = main.app.test_client()
        main.init_db()
    def test_returns_201(self):
        self.assertEqual(self.client.post('/register', json={'username':'alice','email':'a@a.com'}).status_code, 201)
    def test_returns_password(self):
        self.assertIn('password', self.client.post('/register', json={'username':'bob'}).get_json())
    def test_password_is_uuid4(self):
        import re
        pwd = self.client.post('/register', json={'username':'carol'}).get_json()['password']
        self.assertRegex(pwd, r'^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$')
    def test_duplicate_username_409(self):
        self.client.post('/register', json={'username':'dave'})
        self.assertEqual(self.client.post('/register', json={'username':'dave'}).status_code, 409)
    def test_missing_username_400(self):
        self.assertEqual(self.client.post('/register', json={'email':'x@x.com'}).status_code, 400)
    def test_user_stored_in_db(self):
        self.client.post('/register', json={'username':'frank'})
        conn = sqlite3.connect(self.temp_db)
        row = conn.execute("SELECT * FROM users WHERE username='frank'").fetchone()
        conn.close()
        self.assertIsNotNone(row)
    def test_hash_not_plaintext(self):
        resp = self.client.post('/register', json={'username':'grace'})
        pwd = resp.get_json()['password']
        conn = sqlite3.connect(self.temp_db)
        row = conn.execute("SELECT password_hash FROM users WHERE username='grace'").fetchone()
        conn.close()
        self.assertNotEqual(row[0], pwd)
    def test_unique_passwords(self):
        r1 = self.client.post('/register', json={'username':'h1'}).get_json()['password']
        r2 = self.client.post('/register', json={'username':'h2'}).get_json()['password']
        self.assertNotEqual(r1, r2)
    def test_no_email_ok(self):
        self.assertIn(self.client.post('/register', json={'username':'ivan'}).status_code, [200,201])
    def test_get_not_allowed(self):
        self.assertEqual(self.client.get('/register').status_code, 405)

class TestAuthEndpoint(_DBMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        main.app.config['TESTING'] = True
        self.client = main.app.test_client()
        main.init_db()
        main.setup_keys()
        with main._rate_lock: main._request_times.clear()
    def test_returns_200(self):
        self.assertEqual(self.client.post('/auth').status_code, 200)
    def test_has_token(self):
        self.assertIn('token', self.client.post('/auth').get_json())
    def test_jwt_three_parts(self):
        self.assertEqual(len(self.client.post('/auth').get_json()['token'].split('.')), 3)
    def test_expired_200(self):
        self.assertEqual(self.client.post('/auth?expired').status_code, 200)
    def test_expired_has_token(self):
        self.assertIn('token', self.client.post('/auth?expired').get_json())
    def test_basic_auth_header(self):
        creds = base64.b64encode(b'userABC:password123').decode()
        self.assertEqual(self.client.post('/auth', headers={'Authorization': f'Basic {creds}'}).status_code, 200)
    def test_json_body(self):
        self.assertEqual(self.client.post('/auth', json={'username':'userABC','password':'pw'}).status_code, 200)
    def test_no_valid_key_500(self):
        conn = sqlite3.connect(self.temp_db)
        conn.execute('DELETE FROM keys'); conn.commit(); conn.close()
        main.save_key_to_db(main.generate_rsa_key(), int(time.time()) - 3600)
        self.assertEqual(self.client.post('/auth').status_code, 500)
    def test_no_expired_key_500(self):
        conn = sqlite3.connect(self.temp_db)
        conn.execute('DELETE FROM keys'); conn.commit(); conn.close()
        main.save_key_to_db(main.generate_rsa_key(), int(time.time()) + 3600)
        self.assertEqual(self.client.post('/auth?expired').status_code, 500)
    def test_get_not_allowed(self):
        self.assertEqual(self.client.get('/auth').status_code, 405)
    def test_delete_not_allowed(self):
        self.assertEqual(self.client.delete('/auth').status_code, 405)
    def test_put_not_allowed(self):
        self.assertEqual(self.client.put('/auth').status_code, 405)
    def test_log_entry_created(self):
        self.client.post('/auth')
        conn = sqlite3.connect(self.temp_db)
        count = conn.execute('SELECT COUNT(*) FROM auth_logs').fetchone()[0]
        conn.close()
        self.assertGreaterEqual(count, 1)
    def test_log_has_ip(self):
        self.client.post('/auth')
        conn = sqlite3.connect(self.temp_db)
        row = conn.execute('SELECT request_ip FROM auth_logs LIMIT 1').fetchone()
        conn.close()
        self.assertIsNotNone(row[0])
    def test_log_user_id_none_no_user(self):
        self.client.post('/auth')
        conn = sqlite3.connect(self.temp_db)
        row = conn.execute('SELECT user_id FROM auth_logs LIMIT 1').fetchone()
        conn.close()
        self.assertIsNone(row[0])
    def test_log_user_id_set_when_registered(self):
        self.client.post('/register', json={'username':'loguser'})
        creds = base64.b64encode(b'loguser:pw').decode()
        self.client.post('/auth', headers={'Authorization': f'Basic {creds}'})
        conn = sqlite3.connect(self.temp_db)
        row = conn.execute('SELECT user_id FROM auth_logs ORDER BY id DESC LIMIT 1').fetchone()
        conn.close()
        self.assertIsNotNone(row[0])
    def test_multiple_logs(self):
        self.client.post('/auth'); self.client.post('/auth')
        conn = sqlite3.connect(self.temp_db)
        count = conn.execute('SELECT COUNT(*) FROM auth_logs').fetchone()[0]
        conn.close()
        self.assertGreaterEqual(count, 2)

class TestRateLimiter(_DBMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        main.app.config['TESTING'] = True
        self.client = main.app.test_client()
        main.init_db()
        main.setup_keys()
        with main._rate_lock: main._request_times.clear()
    def tearDown(self):
        super().tearDown()
        with main._rate_lock: main._request_times.clear()
    def test_first_10_succeed(self):
        for _ in range(10):
            self.assertNotEqual(self.client.post('/auth').status_code, 429)
    def test_11th_returns_429(self):
        with main._rate_lock:
            main._request_times.clear()
            now = __import__('time').time()
            for _ in range(10):
                main._request_times.append(now)
        self.assertEqual(self.client.post('/auth').status_code, 429)
    def test_resets_after_window(self):
        for _ in range(10): self.client.post('/auth')
        with main._rate_lock: main._request_times.clear()
        self.assertNotEqual(self.client.post('/auth').status_code, 429)
    def test_429_returns_json(self):
        for _ in range(10): self.client.post('/auth')
        resp = self.client.post('/auth')
        self.assertIn('application/json', resp.content_type)
    def test_is_rate_limited_false_initially(self):
        with main._rate_lock: main._request_times.clear()
        self.assertFalse(main._is_rate_limited())
    def test_is_rate_limited_true_after_limit(self):
        with main._rate_lock: main._request_times.clear()
        for _ in range(10): main._is_rate_limited()
        self.assertTrue(main._is_rate_limited())

class TestJWKSEndpoint(_DBMixin, unittest.TestCase):
    def setUp(self):
        super().setUp()
        main.app.config['TESTING'] = True
        self.client = main.app.test_client()
        main.init_db()
        main.setup_keys()
    def _clear(self):
        conn = sqlite3.connect(self.temp_db)
        conn.execute('DELETE FROM keys'); conn.commit(); conn.close()
    def test_returns_200(self):
        self.assertEqual(self.client.get('/.well-known/jwks.json').status_code, 200)
    def test_has_keys(self):
        data = self.client.get('/.well-known/jwks.json').get_json()
        self.assertIn('keys', data)
        self.assertIsInstance(data['keys'], list)
    def test_at_least_one_key(self):
        self.assertGreaterEqual(len(self.client.get('/.well-known/jwks.json').get_json()['keys']), 1)
    def test_key_fields(self):
        for key in self.client.get('/.well-known/jwks.json').get_json()['keys']:
            for f in ['kty','use','kid','n','e']: self.assertIn(f, key)
    def test_no_expired_in_jwks(self):
        self._clear()
        main.save_key_to_db(main.generate_rsa_key(), int(time.time()) - 3600)
        self.assertEqual(self.client.get('/.well-known/jwks.json').get_json()['keys'], [])
    def test_empty_db(self):
        self._clear()
        self.assertEqual(self.client.get('/.well-known/jwks.json').get_json()['keys'], [])
    def test_content_type_json(self):
        self.assertIn('application/json', self.client.get('/.well-known/jwks.json').content_type)
    def test_post_not_allowed(self):
        self.assertEqual(self.client.post('/.well-known/jwks.json').status_code, 405)
    def test_delete_not_allowed(self):
        self.assertEqual(self.client.delete('/.well-known/jwks.json').status_code, 405)

if __name__ == '__main__':
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromModule(__import__(__name__))
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    print(f'Tests run: {result.testsRun} | Failures: {len(result.failures)} | Errors: {len(result.errors)}')
    sys.exit(0 if result.wasSuccessful() else 1)
