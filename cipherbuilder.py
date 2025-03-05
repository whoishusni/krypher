from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Util.Padding import pad
from cipherattributes import CipherAttributes

class CipherBuilder:
    def __init__(self, input_password: str, cipher_salt: bytes = None, cipher_iv: bytes = None):
        """
        Initiate Parameter To Build Cipher
        
        Parameters:
            input_password (str): user Input Password
            cipher_salt (bytes): bytes of given number / text from user
            cipher_iv (bytes): bytes of given number / text from user
        """
        cipherattr = CipherAttributes()
        self.input_password = input_password
        self.cipher_salt = cipher_salt if cipher_salt is not None else cipherattr.get_saltkey() #FIXME: Redundant? 
        self.cipher_iv =  cipher_iv if cipher_iv is not None else cipherattr.get_initialize_vector() #FIXME: Redundant?
        
    def buildcipher(self) -> bytes:
        key = PBKDF2(self.input_password, self.cipher_salt, dkLen=16)
        cipher = AES.new(key, AES.MODE_CBC, iv=self.cipher_iv)
        return cipher
