from mybanner import MyBanner
from time import sleep
import os
import shutil
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from cipherbuilder import CipherBuilder
import zipfile
from zipfile import ZipFile
from readmegen import ReadMeGen
from colorama import Fore, Style
import colorama

def encrypt_data(custom_extension: str, cipher_builder: CipherBuilder, exception_file_extension: tuple, readme_gen: ReadMeGen):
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
        print('Something Went Wrong in Encrypt Data')
        print('-'.center(70,'-'))
    
    else:
        # Process File
        for file in range(len(file_dir)):
            # Detect Directory or File
            file_name = os.path.splitext(file_dir[file])
            if os.path.isdir(file_dir[file]):
                # Compress Directory
                shutil.make_archive(file_name[0],'zip',file_name[0])
                print(f'{Fore.YELLOW}Compressing Folder : {file_name[0]}.zip...{Style.RESET_ALL}')
                sleep(0.03)
            
            elif os.path.isfile(file_dir[file]):
                # Compress File
                with ZipFile(f'{file_name[0]}.zip', 'w', zipfile.ZIP_DEFLATED) as zip_compress:
                    zip_compress.write(file_dir[file])
                    print(f'{Fore.YELLOW}Compressing File : {file_name[0]}.zip...{Style.RESET_ALL}')
                    sleep(0.03)
            
            # Pre-Encrypt Bytes Reader
            with open(f'{file_name[0]}.zip', 'rb') as file_reader:
                bytes_reader = file_reader.read()
                print(f'{Fore.LIGHTCYAN_EX}Processing : {file_name[0]}.zip...{Style.RESET_ALL}')
                sleep(0.03)
                
            # Encrypting Folder And Files
            cipher = cipher_builder.buildcipher()
            cipherfile = cipher.encrypt(pad(bytes_reader, AES.block_size))
            
            # Post-Encrypt, Write Encrypted Data To File with custom extension
            with open(f'{file_name[0]}.{custom_extension}', 'wb') as file_writer:
                file_writer.write(cipherfile)
                print(f'{Fore.LIGHTGREEN_EX}Encrypting : {file_name[0]}.{custom_extension}...{Style.RESET_ALL}')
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
                        
                    print(f'{Fore.RED}Removing Original : {file_remove}...{Style.RESET_ALL}')
                    sleep(0.03)
                    
                except PermissionError as pe:
                    print(' Error Permission '.center(70,'-'))
                    print(f'Permission Error: {pe.filename}')
                    print('-'.center(70,'-'))
                    continue
                
                except Exception:
                    print(' Error Exception '.center(70,'-'))
                    print('Something Went Wrong in \'Removing Original Files and Folders \' Section')
                    print('-'.center(70,'-'))
        
        # Create Readme       
        readme_gen.create_readme()
        sleep(0.03)
        
        print(' Done '.center(70,'-'))   
     
            
def decrypt_data(custom_extension: str, cipher_builder: CipherBuilder, readme_gen: ReadMeGen, extracted_directory: str):
    """
    function to Decrypt File and folders
    
    Params:
        password_file (str): password to protect file
        custom_extension (str): Custom Extension that used in encrypted folder and files
    
    Returns:
        None (none): No Return Value
    """
    try:
        current_dir: list = []
        print(' Processing '.center(70,'-'))
        for dir in os.listdir():
            if dir.endswith(custom_extension):
                current_dir.append(dir)
    
    except FileNotFoundError:
        print(' Error File Not Found'.center(70,'-'))
        print(f'No File Name Stored in Current Folder')
        print('-'.center(70,'-'))
        
    except Exception:
        print(' Error Exception '.center(70,'-'))
        print('Something Went Wrong in Decrypt Data')
        print('-'.center(70,'-'))
    
    else:
        for files in range(len(current_dir)):
            file_name, file_ext = os.path.splitext(current_dir[files])
            
            # read Bytes of datas
            with open(f'{file_name}{file_ext}', 'rb') as file_reader:
                bytes_to_read = file_reader.read()
                print(f'Bytes : {bytes_to_read[:16]}..xxx..{bytes_to_read[-16:]}')
                sleep(0.03)
            
            # Decrypting
            cipher = cipher_builder.buildcipher()
            plain_file = unpad(cipher.decrypt(bytes_to_read),AES.block_size)
            print(f'{Fore.YELLOW}Decrypting : {file_name}{file_ext}...{Style.RESET_ALL}')
            sleep(0.03)
            
            # create directory for extracted data
            if not os.path.exists(extracted_directory):
                os.mkdir(extracted_directory)

            # writing zip file
            with open(f'{file_name}.zip', 'wb') as file_writer:
                bytes_writer = file_writer.write(plain_file)
                if os.path.exists(bytes_writer):
                    pass
                
                print(f'{Fore.LIGHTCYAN_EX}Writing : {file_name}{file_ext} to zip...{Style.RESET_ALL}')
                sleep(0.03)
            
            with ZipFile(f'{file_name}.zip', 'r') as zip_extract:
                if os.path.exists(bytes_writer):
                    pass
                
                zip_extract.extractall(extracted_directory)
                print(f'{Fore.LIGHTGREEN_EX}Extracting Data : {file_name}.zip...{Style.RESET_ALL}')
                sleep(0.03)
            
        new_current_dir = os.listdir()
        for file_remove in new_current_dir:
            if file_remove.endswith((custom_extension,'zip')):
                # add Permission to files and folders
                try:
                    os.chmod(file_remove, 0o777)
                    if os.path.isfile(file_remove):
                        os.remove(file_remove)
                    else:
                        shutil.rmtree(file_remove)
                    print(f'{Fore.RED}Removing Encrypted File : {file_remove}...{Style.RESET_ALL}')
                    sleep(0.03)
                
                except PermissionError as pe:
                    print(' Error Permission '.center(70,'-'))
                    print(f'Permission Error: {pe.filename}')
                    print('-'.center(70,'-'))
                    continue
                
                except Exception:
                    print(' Error Exception '.center(70,'-'))
                    print('Something Went Wrong in \'Removing Encrypted File\' Section')
                    print('-'.center(70,'-'))
        
        # Delete Readme
        readme_gen.delete_readme()
        sleep(0.03)
          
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

def main():
    exception_file_extension: tuple = (
        '.gitignore','.git','README.md','.py','.venv','__pycache__','.exe'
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
            read_me = 'README'
            cipher_builder = CipherBuilder(password_for_encrypt)
            readme_gen = ReadMeGen(read_me)
            extracted_directory = 'extracted_data'
            match(input_menu):
                case 1:
                    encrypt_data(custom_encrypt_extension, cipher_builder, exception_file_extension, readme_gen)
                    
                case 2:
                    decrypt_data(custom_encrypt_extension, cipher_builder,readme_gen, extracted_directory)
            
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
    colorama.init()
    main()
    sleep(10)
