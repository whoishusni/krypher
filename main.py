from mybanner import MyBanner
from time import sleep
import os
import shutil
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from cipherbuilder import CipherBuilder
from zipfile import ZipFile

def encrypt_data(custom_extension: str, cipher_builder: CipherBuilder, exception_file_extension: tuple):
    """
    function to Encrypt Files and Folders
    
    Params:
        password_file (str): password to protect file
        custom_extension (str): Custom Extension that used in encrypted folder and files
    
    Returns:
        None (none): No Return Value
    """
    try:
        # Read All Folder and Files in current dir except given exception
        # And Save it to list  
        print(' Processing '.center(70,'-'))  
        file_dir = []
        for files in os.listdir():
            if not files.endswith(exception_file_extension):
                file_dir.append(files)
    
    except FileNotFoundError:
        print(' Error File Not Found'.center(70,'-'))
        print(f'No File Name Stored in Current Folder')
        print('-'.center(70,'-'))
    
    except Exception:
        print(' Error Exception '.center(70,'-'))
        print('Something Went Wrong')
        print('-'.center(70,'-'))
    
    else:
        # Process File
        for file in range(len(file_dir)):
            file_name = os.path.splitext(file_dir[file])
            
            # Compress To Zip
            with ZipFile(f'{file_name[0]}.zip', 'w') as zip_compress:
                zip_compress.write(file_dir[file])
                print(f'Compressing : {file_name[0]}.zip...')
                sleep(0.03)
            
            # Pre-Encrypt Bytes Reader
            with open(f'{file_name[0]}.zip', 'rb') as file_reader:
                bytes_reader = file_reader.read()
                print(f'Processing : {file_name[0]}.zip...')
                sleep(0.03)
                
            # Encrypting Folder And Files
            cipher = cipher_builder.buildcipher()
            cipherfile = cipher.encrypt(pad(bytes_reader, AES.block_size))
            
            # Post-Encrypt, Write Encrypted Data To File with custom extension
            with open(f'{file_name[0]}.{custom_extension}', 'wb') as file_writer:
                file_writer.write(cipherfile)
                print(f'Encrypting : {file_name[0]}.{custom_extension}...')
                sleep(0.03)
        
        # Remove Original File
        new_current_dir = os.listdir()
        for file_remove in new_current_dir:
            if not file_remove.endswith((custom_extension,'__pycache__','.py','.venv','.exe')):
                # add Permission to files and folders
                try:
                    os.chmod(file_remove, 0o777)
                    if os.path.isfile(file_remove):
                        os.remove(file_remove)
                    else:
                        shutil.rmtree(file_remove)
                    print(f'Removing Original : {file_remove}...')
                    sleep(0.03)
                
                except PermissionError as pe:
                    print(f'Permission Error: {pe.filename}')
                    continue
                
                except Exception:
                    print('Something Went Wrong in \'Removing Original Files and Folders \' Section')
        
        print(' Done '.center(70,'-'))   
     
            
def decrypt_data(custom_extension: str, cipher_builder):
    """
    function to Decrypt File and folders
    
    Params:
        password_file (str): password to protect file
        custom_extension (str): Custom Extension that used in encrypted folder and files
    
    Returns:
        None (none): No Return Value
    """
    try:
        print(' Processing '.center(70,'-'))
        for dir in os.listdir():
            print(dir)
    
    except:
        ...
    
    else:
        print('Decrypt Data Function : Work In Progress')
        print(' Done '.center(70,'-'))
            

def custom_error_message(error_message: str, exit_message: str= None):
    """Function to show custom message when error\n
    or when error input reach its limit

    Params:
        error_message (str): Custom Error Message
        exit_message (str): Custom Exit Message (Optional)
    
    Returns:
        None (none): Return No Data
    """
    sleep(0.5)
    print(error_message)
    sleep(0.5)
    if exit_message is not None:    
        print(exit_message)
        sleep(3)

def message_from_creator():
    ...

def main():
    exception_file_extension: tuple = (
        '.gitignore','.py','.venv','__pycache__','.exe'
    )
    
    # show banner
    mybanner = MyBanner()
    mybanner.show_my_banner()
    
    # Show Menu
    print(' Menu '.center(70,'='))
    print('1. Encrypt Data')
    print('2. Decrypt Data')
    print('0. Exit Apps')
    print('-'.center(70,'-'))
    input_try = 0
    while input_try < 3:
        try:
            input_menu = int(input('Choose Menu: '))
            
        except ValueError as ve:
            print(f'{ve} Is Not Number, Try Again.')
            input_try += 1
            if input_try == 3:
                custom_error_message('Max Tries Reached','Exiting Apps in 3 Seconds...')
                break
            
        else:
            password_for_encrypt = 'husnimubaraq' #TODO: make dynamic, manual input maybe?
            custom_encrypt_extension = 'whoishusni' # TODO: Custom Extension Variable
            match(input_menu):
                case 1:
                    cipher_builder = CipherBuilder(password_for_encrypt)
                    encrypt_data(custom_encrypt_extension, cipher_builder, exception_file_extension)
                    
                case 2:
                    decrypt_data(custom_encrypt_extension, cipher_builder)
            
                case 0:
                    sleep(0.5)
                    print('Exiting Apps in 3 Seconds...')
                    sleep(3)
                    break
                
                case _:
                    print(f'No Menu {input_menu} Available')
                    input_try += 1
                    if input_try == 3:
                        custom_error_message('Max Tries Reached','Exiting Apps in 3 Seconds...')
                        break

if __name__ == '__main__':
    main()
    sleep(10)