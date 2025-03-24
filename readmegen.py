import os

message: str = fr'''
 _     _  _______  ______    __    _  ___   __    _  _______ 
| | _ | ||   _   ||    _ |  |  |  | ||   | |  |  | ||       |
| || || ||  |_|  ||   | ||  |   |_| ||   | |   |_| ||    ___|
|       ||       ||   |_||_ |       ||   | |       ||   | __ 
|       ||       ||    __  ||  _    ||   | |  _    ||   ||  |
|   _   ||   _   ||   |  | || | |   ||   | | | |   ||   |_| |
|__| |__||__| |__||___|  |_||_|  |__||___| |_|  |__||_______|
=============================================================
Your Files And Folders Are Encrypted, Use Decrypt Menu in 
This Apps To Decrypt Your Files And Folders

Ask Me If You Have Any Question

- HUSNI
'''

class ReadMeGen:
    def __init__(self, created_file_name: str):
        self.created_file_name = created_file_name
    
    def create_readme(self):
        with open(f'{self.created_file_name}.txt', 'w', newline='', encoding='utf-8') as readme_writer:
            readme_writer.write(message)
        
        print(f'Creating {self.created_file_name}.txt...')
    
    def delete_readme(self):
        if os.path.exists(f'{self.created_file_name}.txt'):
            os.remove(f'{self.created_file_name}.txt')
        
        else:
            pass
        
        print(f'Deleting {self.created_file_name}.txt...')
        
