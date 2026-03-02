# OneNote Password Recovery Tool

Just a simple and inefficient tool to test passwords against protected OneNote files.  

## Usage
 1. Extract the password hash from an encrypted OneNote file:  
  `python one-extract.py <path/to/notes.one> <path/to/output/passhash.json>`  
 2. Test the passwords in your list of password candidates:  
  `node one-brute.js <path/to/passhash.json> <path/to/input/passwords-list.txt>`  
