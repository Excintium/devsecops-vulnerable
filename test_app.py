import unittest

from app import app


class TestHello(unittest.TestCase):
    def test_hello(self):
        respuesta = app.test_client().get('/hello?name=TEST')
        self.assertEqual(respuesta.status_code, 200)
        self.assertEqual(respuesta.get_data(as_text=True), "Hello, TEST!")


if __name__ == '__main__':
    unittest.main()
