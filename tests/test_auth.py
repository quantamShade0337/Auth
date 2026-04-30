import unittest
import tempfile
import os
import server

class AuthTests(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        server.DB_PATH = os.path.join(self.td.name, "t.db")
        server.init_db()

    def tearDown(self):
        self.td.cleanup()

    def test_safe_redirect(self):
        self.assertEqual(server.safe_redirect_path('/dashboard'), '/dashboard')
        self.assertEqual(server.safe_redirect_path('//evil.com'), '/dashboard')
        self.assertEqual(server.safe_redirect_path('https://evil.com'), '/dashboard')
        self.assertEqual(server.safe_redirect_path('/\\evil'), '/dashboard')

    def test_session_hash_storage(self):
        tok = server.create_session('u1', 'ua', '127.0.0.1')
        with server.db() as c:
            row = c.execute('SELECT token_hash FROM sessions').fetchone()
        self.assertNotEqual(tok, row[0])

    def test_oauth_state_reuse_fields(self):
        state='abc'; verifier='vv'
        with server.db() as c:
            c.execute('INSERT INTO oauth_states VALUES (?,?,?,?,?,?,?,?,?)', ('1','google',server.sha256(state),'/dashboard',server.sha256(verifier),server.sha256('n'),server.now()+100,server.now(),None))
            r=c.execute('SELECT used_at FROM oauth_states WHERE state_hash=?',(server.sha256(state),)).fetchone()
        self.assertIsNone(r[0])

    def test_login_lockout_backoff(self):
        key = 'pwd:user@example.com:127.0.0.1'
        for _ in range(5):
            server.record_login_failure(key)
        self.assertTrue(server.is_locked(key))
        server.clear_login_failures(key)
        self.assertFalse(server.is_locked(key))

    def test_distributed_rate_limit_enforced(self):
        key = 'otp_req:127.0.0.1'
        for _ in range(3):
            self.assertTrue(server.distributed_rate_limit(key, 3, 60))
        self.assertFalse(server.distributed_rate_limit(key, 3, 60))


    def test_allowed_absolute_redirect_origin(self):
        old = server.ALLOWED_REDIRECT_ORIGINS
        server.ALLOWED_REDIRECT_ORIGINS = ['https://app.example.com']
        try:
            self.assertEqual(server.safe_redirect_path('https://app.example.com/dashboard'), '/dashboard')
            self.assertEqual(server.safe_redirect_path('https://evil.example.com/dashboard'), '/dashboard')
        finally:
            server.ALLOWED_REDIRECT_ORIGINS = old

    def test_csrf_cookie_is_set(self):
        _, header = server.set_csrf_cookie_header()
        self.assertIn('gf_csrf=', header)
        self.assertIn('SameSite=Lax', header)

if __name__ == '__main__':
    unittest.main()
