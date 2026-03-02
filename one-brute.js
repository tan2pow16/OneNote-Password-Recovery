'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

/*
 * Author: github.com/tan2pow16
 * Params:
 *  `conf`  -> hashed password to be cracked
 *  `plist` -> an array of password candidates
 */

function brute(conf, plist, standalone = false)
{
  const rounds = conf.spinCount;
  const algo = conf.hashAlgorithm;
  const salt = Buffer.from(conf.saltValue, 'base64');
  const blk1 = Buffer.from('FEA7D2763B4B9E79', 'hex');
  const blk2 = Buffer.from('D7AA0F6D3061344E', 'hex');
  const chk = Buffer.from(conf.encryptedVerifierHashInput, 'base64');
  const echk = Buffer.from(conf.encryptedVerifierHashValue, 'base64');

  const ibuf = Buffer.allocUnsafe(4);
  let digest;

  for(let passwd of plist)
  {
    digest = crypto.createHash(algo);
    digest.update(salt);
    digest.update(Buffer.from(passwd, 'utf16le'));
    let seed = digest.digest();
    for(let i = 0 ; i < rounds ; i++)
    {
      ibuf.writeUInt32LE(i);
      digest = crypto.createHash(algo);
      digest.update(ibuf);
      digest.update(seed);
      seed = digest.digest();
    }

    digest = crypto.createHash(algo);
    digest.update(seed);
    digest.update(blk1);
    let key1 = digest.digest();

    digest = crypto.createHash(algo);
    digest.update(seed);
    digest.update(blk2);
    let key2 = digest.digest();

    let dcp = crypto.createDecipheriv('aes-256-cbc', key1.subarray(0, 0x20), salt);
    dcp.setAutoPadding(false);
    let hash1 = Buffer.concat([dcp.update(chk), dcp.final()]);

    digest = crypto.createHash(algo);
    digest.update(hash1);
    hash1 = digest.digest();

    dcp = crypto.createDecipheriv('aes-256-cbc', key2.subarray(0, 0x20), salt);
    dcp.setAutoPadding(false);
    let hash2 = Buffer.concat([dcp.update(echk), dcp.final()]);

    if(hash1.toString('base64') == hash2.toString('base64'))
    {
      if(standalone)
      {
        console.log('Correct password: "%s".', passwd);
      }
      return passwd;
    }
    else if(standalone)
    {
      console.log('Phrase "%s" isn\'t it.', passwd);
    }
  }

  return null;
}

function __main__(args)
{
  if(args.length < 2)
  {
    console.log('Usage: %s <path/to/config.json> <path/to/passwd/list.txt>', path.basename(__filename));
    return 1;
  }

  try
  {
    let conf = JSON.parse(fs.readFileSync(args[0]));
    let list = fs.readFileSync(args[1]).toString().split(/\r?\n/g);
    brute(conf, list, true);
  }
  catch(err)
  {
    console.error(err);
    return -1;
  }
}

if(require.main === module)
{
  process.exitCode = __main__(process.argv.slice(2)) || 0;
}
else
{
  module.exports = brute;
}
