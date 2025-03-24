from colorama import Fore, Style
import colorama
import random

class MyBanner:
    colorama.init()
    
    def __init__(self):
        pass
    
    def show_my_banner(self):
        color_list = ['BLUE', 'GREEN', 'CYAN', 'LIGHTYELLOW_EX']
        random_color = random.choice(color_list)
        color_dict = {
            'BLUE': Fore.BLUE,
            'GREEN': Fore.GREEN,
            'CYAN': Fore.CYAN,
            'LIGHTYELLOW_EX': Fore.LIGHTYELLOW_EX
        }
        
        print(f'''{color_dict[random_color]}
 /$$   /$$                               /$$                          
| $$  /$$/                              | $$                          
| $$ /$$/   /$$$$$$  /$$   /$$  /$$$$$$ | $$$$$$$   /$$$$$$   /$$$$$$ 
| $$$$$/   /$$__  $$| $$  | $$ /$$__  $$| $$__  $$ /$$__  $$ /$$__  $$
| $$  $$  | $$  \__/| $$  | $$| $$  \ $$| $$  \ $$| $$$$$$$$| $$  \__/
| $$\  $$ | $$      | $$  | $$| $$  | $$| $$  | $$| $$_____/| $$      
| $$ \  $$| $$      |  $$$$$$$| $$$$$$$/| $$  | $$|  $$$$$$$| $$      
|__/  \__/|__/       \____  $$| $$____/ |__/  |__/ \_______/|__/      
Version : 1.0        /$$  | $$| $$ Krypher = Kry(Cry)ptography                                   
Author  : Husni     |  $$$$$$/| $$           and Cipher                                    
                     \______/ |__/                                    {Style.RESET_ALL}''')
