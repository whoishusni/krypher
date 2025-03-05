from cipherattributes import CipherAttributes

attr = CipherAttributes()
generator = attr.generate_bytes()
for generated_bytes in generator:
    print(f'Generated : {generated_bytes}')