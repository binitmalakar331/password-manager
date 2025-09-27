import tkinter as tk
from tkinter import ttk, messagebox, simpledialog
import json
import os
import secrets
import string
import hashlib
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import base64

class PasswordManager:
    def __init__(self):
        self.data_file = "passwords.json"
        self.salt_file = "salt.key"
        self.master_hash_file = "master.hash"
        self.fernet = None
        self.master_password = None
        
        # Create main window
        self.root = tk.Tk()
        self.root.title("🔐 Secure Password Manager")
        self.root.geometry("800x600")
        self.root.configure(bg='#2c3e50')
        
        # Configure style
        self.setup_styles()
        
        # Initialize application
        self.setup_master_password()
        if self.master_password:
            self.create_main_interface()
            self.load_data()
        else:
            self.root.destroy()
            return

    def setup_styles(self):
        """Configure custom styles for the application"""
        style = ttk.Style()
        style.theme_use('clam')
        
        # Configure colors
        style.configure('Title.TLabel', font=('Arial', 16, 'bold'), 
                       background='#2c3e50', foreground='#ecf0f1')
        style.configure('Heading.TLabel', font=('Arial', 12, 'bold'),
                       background='#2c3e50', foreground='#3498db')
        style.configure('Custom.TEntry', font=('Arial', 10))
        style.configure('Custom.TButton', font=('Arial', 10))

    def derive_key(self, password: str, salt: bytes) -> bytes:
        """Derive encryption key from password"""
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000,
        )
        key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
        return key

    def setup_master_password(self):
        """Handle master password creation or verification"""
        if not os.path.exists(self.master_hash_file):
            # First time setup
            self.create_master_password()
        else:
            # Verify existing master password
            self.verify_master_password()

    def create_master_password(self):
        """Create new master password"""
        password = simpledialog.askstring("Setup", "Create Master Password:", show='*')
        if not password:
            return
        
        confirm = simpledialog.askstring("Setup", "Confirm Master Password:", show='*')
        if password != confirm:
            messagebox.showerror("Error", "Passwords don't match!")
            return self.create_master_password()
        
        # Generate salt and save master password hash
        salt = os.urandom(32)
        with open(self.salt_file, 'wb') as f:
            f.write(salt)
        
        # Hash master password
        master_hash = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 100000)
        with open(self.master_hash_file, 'wb') as f:
            f.write(master_hash)
        
        # Setup encryption
        key = self.derive_key(password, salt)
        self.fernet = Fernet(key)
        self.master_password = password
        
        messagebox.showinfo("Success", "Master password created successfully!")

    def verify_master_password(self):
        """Verify existing master password"""
        password = simpledialog.askstring("Login", "Enter Master Password:", show='*')
        if not password:
            return
        
        try:
            # Load salt
            with open(self.salt_file, 'rb') as f:
                salt = f.read()
            
            # Load stored hash
            with open(self.master_hash_file, 'rb') as f:
                stored_hash = f.read()
            
            # Verify password
            password_hash = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 100000)
            
            if password_hash == stored_hash:
                # Setup encryption
                key = self.derive_key(password, salt)
                self.fernet = Fernet(key)
                self.master_password = password
                messagebox.showinfo("Success", "Login successful!")
            else:
                messagebox.showerror("Error", "Invalid master password!")
                self.verify_master_password()
        except Exception as e:
            messagebox.showerror("Error", f"Error verifying password: {str(e)}")

    def create_main_interface(self):
        """Create the main application interface"""
        # Title
        title_frame = tk.Frame(self.root, bg='#2c3e50')
        title_frame.pack(fill='x', padx=20, pady=10)
        
        title_label = ttk.Label(title_frame, text="🔐 Password Manager", 
                               style='Title.TLabel')
        title_label.pack()
        
        # Main container
        main_frame = tk.Frame(self.root, bg='#34495e', relief='raised', bd=2)
        main_frame.pack(fill='both', expand=True, padx=20, pady=10)
        
        # Left panel - Input form
        left_frame = tk.Frame(main_frame, bg='#34495e')
        left_frame.pack(side='left', fill='both', expand=True, padx=10, pady=10)
        
        # Input fields
        ttk.Label(left_frame, text="Add New Credential", 
                 style='Heading.TLabel').pack(anchor='w', pady=(0, 10))
        
        # Website
        ttk.Label(left_frame, text="Website:", background='#34495e', 
                 foreground='white').pack(anchor='w')
        self.website_entry = ttk.Entry(left_frame, style='Custom.TEntry', width=40)
        self.website_entry.pack(fill='x', pady=(0, 10))
        
        # Username
        ttk.Label(left_frame, text="Username:", background='#34495e', 
                 foreground='white').pack(anchor='w')
        self.username_entry = ttk.Entry(left_frame, style='Custom.TEntry', width=40)
        self.username_entry.pack(fill='x', pady=(0, 10))
        
        # Password
        password_frame = tk.Frame(left_frame, bg='#34495e')
        password_frame.pack(fill='x', pady=(0, 10))
        
        ttk.Label(password_frame, text="Password:", background='#34495e', 
                 foreground='white').pack(anchor='w')
        
        password_input_frame = tk.Frame(password_frame, bg='#34495e')
        password_input_frame.pack(fill='x')
        
        self.password_entry = ttk.Entry(password_input_frame, style='Custom.TEntry', 
                                       show='*', width=30)
        self.password_entry.pack(side='left', fill='x', expand=True)
        
        self.show_password_var = tk.BooleanVar()
        show_btn = tk.Checkbutton(password_input_frame, text="Show", 
                                 variable=self.show_password_var,
                                 command=self.toggle_password_visibility,
                                 bg='#34495e', fg='white', selectcolor='#2c3e50')
        show_btn.pack(side='right', padx=(5, 0))
        
        # Password generator options
        gen_frame = tk.LabelFrame(left_frame, text="Password Generator", 
                                 bg='#34495e', fg='white')
        gen_frame.pack(fill='x', pady=(10, 0))
        
        # Length
        length_frame = tk.Frame(gen_frame, bg='#34495e')
        length_frame.pack(fill='x', padx=10, pady=5)
        
        ttk.Label(length_frame, text="Length:", background='#34495e', 
                 foreground='white').pack(side='left')
        self.length_var = tk.StringVar(value="16")
        length_spin = tk.Spinbox(length_frame, from_=8, to=64, width=5, 
                                textvariable=self.length_var)
        length_spin.pack(side='left', padx=(10, 0))
        
        # Options
        options_frame = tk.Frame(gen_frame, bg='#34495e')
        options_frame.pack(fill='x', padx=10, pady=5)
        
        self.include_symbols = tk.BooleanVar(value=True)
        self.include_numbers = tk.BooleanVar(value=True)
        self.include_uppercase = tk.BooleanVar(value=True)
        self.include_lowercase = tk.BooleanVar(value=True)
        
        tk.Checkbutton(options_frame, text="Symbols", variable=self.include_symbols,
                      bg='#34495e', fg='white', selectcolor='#2c3e50').pack(side='left')
        tk.Checkbutton(options_frame, text="Numbers", variable=self.include_numbers,
                      bg='#34495e', fg='white', selectcolor='#2c3e50').pack(side='left')
        tk.Checkbutton(options_frame, text="Uppercase", variable=self.include_uppercase,
                      bg='#34495e', fg='white', selectcolor='#2c3e50').pack(side='left')
        tk.Checkbutton(options_frame, text="Lowercase", variable=self.include_lowercase,
                      bg='#34495e', fg='white', selectcolor='#2c3e50').pack(side='left')
        
        # Buttons
        button_frame = tk.Frame(left_frame, bg='#34495e')
        button_frame.pack(fill='x', pady=(20, 0))
        
        ttk.Button(button_frame, text="Generate Password", 
                  command=self.generate_password).pack(side='left', padx=(0, 10))
        ttk.Button(button_frame, text="Save Credential", 
                  command=self.save_credential).pack(side='left')
        
        # Right panel - Search and list
        right_frame = tk.Frame(main_frame, bg='#34495e')
        right_frame.pack(side='right', fill='both', expand=True, padx=10, pady=10)
        
        # Search
        ttk.Label(right_frame, text="Stored Credentials", 
                 style='Heading.TLabel').pack(anchor='w', pady=(0, 10))
        
        search_frame = tk.Frame(right_frame, bg='#34495e')
        search_frame.pack(fill='x', pady=(0, 10))
        
        ttk.Label(search_frame, text="Search:", background='#34495e', 
                 foreground='white').pack(side='left')
        self.search_entry = ttk.Entry(search_frame, style='Custom.TEntry')
        self.search_entry.pack(side='left', fill='x', expand=True, padx=(10, 0))
        self.search_entry.bind('<KeyRelease>', self.filter_credentials)
        
        # Credentials list
        list_frame = tk.Frame(right_frame, bg='#34495e')
        list_frame.pack(fill='both', expand=True)
        
        # Treeview for credentials
        columns = ('Website', 'Username')
        self.tree = ttk.Treeview(list_frame, columns=columns, show='headings', height=15)
        
        # Define headings
        self.tree.heading('Website', text='Website')
        self.tree.heading('Username', text='Username')
        
        # Configure column widths
        self.tree.column('Website', width=150)
        self.tree.column('Username', width=150)
        
        # Scrollbar
        scrollbar = ttk.Scrollbar(list_frame, orient='vertical', command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)
        
        # Pack treeview and scrollbar
        self.tree.pack(side='left', fill='both', expand=True)
        scrollbar.pack(side='right', fill='y')
        
        # Bind double-click to retrieve password
        self.tree.bind('<Double-1>', self.retrieve_password)
        
        # Context menu
        self.create_context_menu()
        
        # Bottom buttons
        bottom_frame = tk.Frame(right_frame, bg='#34495e')
        bottom_frame.pack(fill='x', pady=(10, 0))
        
        ttk.Button(bottom_frame, text="Retrieve Password", 
                  command=self.retrieve_password).pack(side='left', padx=(0, 10))
        ttk.Button(bottom_frame, text="Delete Selected", 
                  command=self.delete_credential).pack(side='left', padx=(0, 10))
        ttk.Button(bottom_frame, text="Export Data", 
                  command=self.export_data).pack(side='left')

    def create_context_menu(self):
        """Create right-click context menu"""
        self.context_menu = tk.Menu(self.root, tearoff=0)
        self.context_menu.add_command(label="Retrieve Password", 
                                     command=self.retrieve_password)
        self.context_menu.add_command(label="Copy Username", 
                                     command=self.copy_username)
        self.context_menu.add_command(label="Copy Password", 
                                     command=self.copy_password)
        self.context_menu.add_separator()
        self.context_menu.add_command(label="Delete", 
                                     command=self.delete_credential)
        
        self.tree.bind('<Button-3>', self.show_context_menu)

    def show_context_menu(self, event):
        """Show context menu on right-click"""
        try:
            self.context_menu.tk_popup(event.x_root, event.y_root)
        finally:
            self.context_menu.grab_release()

    def toggle_password_visibility(self):
        """Toggle password visibility"""
        if self.show_password_var.get():
            self.password_entry.configure(show='')
        else:
            self.password_entry.configure(show='*')

    def generate_password(self):
        """Generate a strong random password"""
        try:
            length = int(self.length_var.get())
            if length < 1:
                raise ValueError("Password length must be at least 1")
            
            chars = ""
            if self.include_lowercase.get():
                chars += string.ascii_lowercase
            if self.include_uppercase.get():
                chars += string.ascii_uppercase
            if self.include_numbers.get():
                chars += string.digits
            if self.include_symbols.get():
                chars += "!@#$%^&*()_+-=[]{}|;:,.<>?"
            
            if not chars:
                messagebox.showerror("Error", "Please select at least one character type!")
                return
            
            password = ''.join(secrets.choice(chars) for _ in range(length))
            self.password_entry.delete(0, tk.END)
            self.password_entry.insert(0, password)
            
        except ValueError as e:
            messagebox.showerror("Error", f"Invalid password length: {str(e)}")

    def save_credential(self):
        """Save a new credential"""
        website = self.website_entry.get().strip()
        username = self.username_entry.get().strip()
        password = self.password_entry.get()
        
        if not all([website, username, password]):
            messagebox.showerror("Error", "Please fill in all fields!")
            return
        
        try:
            # Load existing data
            data = self.load_encrypted_data()
            
            # Add new credential
            if website in data:
                if not messagebox.askyesno("Confirm", 
                    f"Credential for {website} already exists. Overwrite?"):
                    return
            
            data[website] = {
                'username': username,
                'password': password
            }
            
            # Save encrypted data
            self.save_encrypted_data(data)
            
            # Clear form
            self.website_entry.delete(0, tk.END)
            self.username_entry.delete(0, tk.END)
            self.password_entry.delete(0, tk.END)
            
            # Refresh list
            self.refresh_credentials_list()
            
            messagebox.showinfo("Success", "Credential saved successfully!")
            
        except Exception as e:
            messagebox.showerror("Error", f"Failed to save credential: {str(e)}")

    def load_encrypted_data(self):
        """Load and decrypt data"""
        if not os.path.exists(self.data_file):
            return {}
        
        try:
            with open(self.data_file, 'rb') as f:
                encrypted_data = f.read()
            
            if not encrypted_data:
                return {}
            
            decrypted_data = self.fernet.decrypt(encrypted_data)
            return json.loads(decrypted_data.decode())
        except Exception:
            return {}

    def save_encrypted_data(self, data):
        """Encrypt and save data"""
        json_data = json.dumps(data, indent=2)
        encrypted_data = self.fernet.encrypt(json_data.encode())
        
        with open(self.data_file, 'wb') as f:
            f.write(encrypted_data)

    def load_data(self):
        """Load data and populate the list"""
        self.refresh_credentials_list()

    def refresh_credentials_list(self):
        """Refresh the credentials list"""
        # Clear existing items
        for item in self.tree.get_children():
            self.tree.delete(item)
        
        # Load and display data
        data = self.load_encrypted_data()
        for website, cred in data.items():
            self.tree.insert('', tk.END, values=(website, cred['username']))

    def filter_credentials(self, event=None):
        """Filter credentials based on search"""
        search_term = self.search_entry.get().lower()
        
        # Clear existing items
        for item in self.tree.get_children():
            self.tree.delete(item)
        
        # Load and filter data
        data = self.load_encrypted_data()
        for website, cred in data.items():
            if (search_term in website.lower() or 
                search_term in cred['username'].lower()):
                self.tree.insert('', tk.END, values=(website, cred['username']))

    def retrieve_password(self, event=None):
        """Retrieve and display password for selected credential"""
        selection = self.tree.selection()
        if not selection:
            messagebox.showwarning("Warning", "Please select a credential!")
            return
        
        item = self.tree.item(selection[0])
        website = item['values'][0]
        
        data = self.load_encrypted_data()
        if website in data:
            password = data[website]['password']
            
            # Copy to clipboard
            self.root.clipboard_clear()
            self.root.clipboard_append(password)
            
            messagebox.showinfo("Password Retrieved", 
                f"Password for {website} copied to clipboard!\n"
                f"Username: {data[website]['username']}")

    def copy_username(self):
        """Copy username to clipboard"""
        selection = self.tree.selection()
        if not selection:
            return
        
        item = self.tree.item(selection[0])
        username = item['values'][1]
        
        self.root.clipboard_clear()
        self.root.clipboard_append(username)
        messagebox.showinfo("Copied", "Username copied to clipboard!")

    def copy_password(self):
        """Copy password to clipboard"""
        selection = self.tree.selection()
        if not selection:
            return
        
        item = self.tree.item(selection[0])
        website = item['values'][0]
        
        data = self.load_encrypted_data()
        if website in data:
            password = data[website]['password']
            self.root.clipboard_clear()
            self.root.clipboard_append(password)
            messagebox.showinfo("Copied", "Password copied to clipboard!")

    def delete_credential(self):
        """Delete selected credential"""
        selection = self.tree.selection()
        if not selection:
            messagebox.showwarning("Warning", "Please select a credential to delete!")
            return
        
        item = self.tree.item(selection[0])
        website = item['values'][0]
        
        if messagebox.askyesno("Confirm Delete", 
            f"Are you sure you want to delete the credential for {website}?"):
            
            data = self.load_encrypted_data()
            if website in data:
                del data[website]
                self.save_encrypted_data(data)
                self.refresh_credentials_list()
                messagebox.showinfo("Deleted", "Credential deleted successfully!")

    def export_data(self):
        """Export data to a file"""
        try:
            data = self.load_encrypted_data()
            if not data:
                messagebox.showinfo("Info", "No data to export!")
                return
            
            # Create export data (without passwords for security)
            export_data = {}
            for website, cred in data.items():
                export_data[website] = {
                    'username': cred['username'],
                    'password': '***ENCRYPTED***'
                }
            
            filename = f"password_export_{hash(self.master_password) % 10000}.json"
            with open(filename, 'w') as f:
                json.dump(export_data, f, indent=2)
            
            messagebox.showinfo("Success", f"Data exported to {filename}")
            
        except Exception as e:
            messagebox.showerror("Error", f"Failed to export data: {str(e)}")

    def run(self):
        """Start the application"""
        if hasattr(self, 'root') and self.root.winfo_exists():
            self.root.mainloop()

if __name__ == "__main__":
    # Check for required dependencies
    try:
        from cryptography.fernet import Fernet
    except ImportError:
        print("Error: cryptography library not found!")
        print("Install it using: pip install cryptography")
        exit(1)
    
    app = PasswordManager()
    app.run()