import json;
import sys;
from xml.etree import ElementTree;

'''
' Author: github.com/tan2pow16
' Params:
'  `buf` -> raw onenote file content
'''

def one_extract_first_valid(buf):
  pos0 = 0;
  while pos0 < len(buf):
    tmp = buf.decode('latin1', errors = 'ignore');
    pos1 = tmp.index('<encryption ', pos0);
    pos2 = tmp.index('</encryption>', pos1) + 13;

    pos0 = pos2;

    try:
      ret = {};
      obj = ElementTree.fromstring(tmp[pos1:pos2]);

      # Hey Python guys, if you see this, please propose a PEP that separates this namespace stuff into another function. The syntax here looks both confusing and ugly af.
      key_encryptors = obj.find('{*}keyEncryptors');
      if key_encryptors == None:
        continue;
      #end-if

      key_encryptor = key_encryptors.find('{*}keyEncryptor');
      if key_encryptor == None:
        continue;
      #end-if

      encrypted_key = key_encryptor.find('{*}encryptedKey');
      if encrypted_key == None:
        continue;
      #end-if

      attrs = [
        'spinCount',
        'hashAlgorithm',
        'saltValue',
        'encryptedVerifierHashInput',
        'encryptedVerifierHashValue'
      ];
      for attr in attrs:
        item = encrypted_key.get(attr);
        if not item:
          break;
        #end-if
        ret[attr] = item;
      else:
        return json.dumps(ret);
      #end-for
    except:
      continue;
    #end-try
  #end-while

  return None;
#end-def

def __main__(args):
  if(len(args) != 3):
    print('Usage: %s <path/to/protected.one> <path/to/output.json>' % args[0]);
    return;
  #end-if

  f = open(args[1], 'rb');
  b = f.read();
  f.close();

  ret = one_extract_first_valid(b);
  f = open(args[2], 'w');
  f.write(ret);
  f.close();

  print('Done!');
#end-def

if __name__ == '__main__':
  __main__(sys.argv);
#end-if
