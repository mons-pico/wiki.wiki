The Pico encoding is a very simple wrapper format for the exchange and analysis of malware.  This page describes the structure of the file.  Note that the format itself is Copyright (c) 2012 by UT-Battelle, LLC., but use of the format is unrestricted.  In the following hexadecimal literals are indicated by a leading `0x`, as in C.  All numbers are stored in "network byte order" (big endian).

## Pico-Encoded File Format
<table>
<tr>
<th>Item / Description</th>
<th>File Offset (zero based)</th>
<th>Length (bytes)</th>
<th>Required?</th>
</tr>

<tr>
<td><b>Magic String</b><br>The magic string signifies that this is a Pico-encoded file.  It is always the two (hex) bytes 0x91 0xC0, in order.</td>
<td>0</td>
<td>2</td>
<td>YES</td>
</tr>

<tr>
<td><b>Major Version</b><br>The major version of the Pico standard used by this file.</td>
<td>2</td>
<td>2</td>
<td>YES</td>
</tr>

<tr>
<td><b>Minor Version</b><br>The minor version of the Pico standard used by this file.</td>
<td>4</td>
<td>2</td>
<td>YES</td>
</tr>

<tr>
<td><b>Offset</b><br>The zero-based offset within the file of the first byte of encoded data.</td>
<td>6</td>
<td>4</td>
<td>YES</td>
</tr>

<tr>
<td><b>Hash</b><br>The MD5 hash of the unencoded data in the file.</td>
<td>10</td>
<td>16</td>
<td>YES</td>
</tr>

<tr>
<td><b>Key Length</b><br>The number of bytes in the key used to encode the file.  Keys must be at least one byte long.</td>
<td>26</td>
<td>2</td>
<td>YES</td>
</tr>

<tr>
<td><b>Key</b><br>The encryption key used to encode the file.</td>
<td>28</td>
<td>(specified by key size; at least one byte)</td>
<td>YES</td>
</tr>

<tr>
<td><b>Metadata</b><br>Optional metadata.</td>
<td>(immediately after Key)</td>
<td>(up to but not including Data)</td>
<td>NO (may be length zero)</td>
</tr>

<tr>
<td><b>Data</b><br>The encrypted data.</td>
<td>(specified by Offset)</td>
<td>(to end of file)</td>
<td>NO (may be length zero)</td>
</tr>
</table>

## Encryption
The Pico format is designed to render malware inactive while keeping the bytes easily and rapidly accessible.  As such the point of encryption is to (1) avoid anti-malware software and (2) be transparent.  Thus this is encryption in a very loose sense.

Symmetric encryption is used (the same key is used to encrypt as to decrypt).  An arbitrary key *k* is specified of size *s*.  The *n* th byte *b* is encoded (and decoded) via *b* ' = *b* xor *k* ( *n* mod *s* ).

This is extremely easy to implement and is suitable for acceleration using vector processing.  The following is an example of the encryption / decryption routine in C.

```c
/**
 * Encrypt or decrypt the data in place using the provided key.
 * @param data         The data to encrypt or decrypt.
 * @param len          Length of the data array.
 * @param key          The encryption key.
 * @param keylen       The number of bytes in the key.
 * @param position     The position of the data in the overall data stream.
 * @return The data.
 */
byte* crypt(byte* data, int len, byte* key, int keylen, long position) {
  for (int index = 0; index < len; index++) {
    data[index] ^= key[(int)(index+position) % keylen];
  } /* Process all bytes. */
  return data;
}
```
