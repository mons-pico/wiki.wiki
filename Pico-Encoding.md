The Pico encoding is a very simple wrapper format for the exchange and analysis of malware.  This page describes the structure of the file.  Note that the format itself is Copyright (c) 2012 by UT-Battelle, LLC., but use of the format is unrestricted.  In the following hexadecimal literals are indicated by a leading `0x`, as in C.  All numbers are stored in "network byte order" (big endian).

## Very Short Description
It is possible to decode the content of a Pico encoded file without knowing anything about the specifics of the version used.  The Pico header is limited by the offset, which is a 32-bit integer, and can have any structure provided the following minimum requirements are met.

1. The magic bytes `91 c0` must appear at the start of the stream.
1. The next four bytes must contain the version of the encoding.
1. The next four bytes must contain the zero-based offset within the stream of the first encoded byte.
1. The next 16 bytes must contain the MD5 hash of the unencrypted content.
1. The next two bytes must contain the key length, and the key bytes must immediately follow.

Note that MD5 is used in spite of its weaknesses.  We don't care about cryptographic strength here; the hash is used as a CRC for the file contents, and can be ignored.  If you wish to include a different hash you may do so after the key, and adjust the offset accordingly.

The bytes between the end of the key and the start of the data, if any, are reserved for future expansion and for metadata.

The simplest method to decode a file looks something like this.

```c
#include <arpa/inet.h> /* POSIX */
#include <stdio.h>
#include <stdint.h>
int main( int argc, char * argv ) {
  struct pico_hdr {
    char magic[2];
    uint16_t major;
    uint16_t minor;
    uint32_t offset;
    char hash[16];
    uint16_t keylength;
  } hdr;
  char ch;
  size_t value;
  char * key;
  uint64_t index = 0L, position = 0L;
  /* Read the fixed part of the header. */
  value = fread(&hdr.magic, 1, sizeof(hdr.magic), stdin);
  position += value;
  value = fread(&hdr.major, 1, sizeof(hdr.major), stdin);
  position += value;
  hdr.major = ntohs(hdr.major);
  value = fread(&hdr.minor, 1, sizeof(hdr.minor), stdin);
  position += value;
  hdr.minor = ntohs(hdr.minor);
  value = fread(&hdr.offset, 1, sizeof(hdr.offset), stdin);
  position += value;
  hdr.offset = ntohl(hdr.offset);
  value = fread(&hdr.hash, 1, sizeof(hdr.hash), stdin);
  position += value;
  value = fread(&hdr.keylength, 1, sizeof(hdr.keylength), stdin);
  position += value;
  hdr.keylength = ntohs(hdr.keylength);
  fprintf(stderr, "Offset = %08x\n", hdr.offset);
  /* Read the key. */
  key = malloc(hdr.keylength);
  value = fread(key, 1, hdr.keylength, stdin);
  position += value;
  if (value != hdr.keylength) {
    fprintf(stderr, "ERROR: Missing key.\n");
    fprintf(stderr, "Expected %04x but got %04lx.\n", hdr.keylength, value);
    exit(2);
  }
  while (position < hdr.offset) {
    fgetc(stdin);
    ++position;
  } // Move to the first encrypted byte.
  /* Decrypt all bytes. */
  while ((ch = fgetc(stdin)) != EOF) {
    // Decrypt the byte.
    ch = (ch & 0xff) ^ key[index % hdr.keylength];
    fputc(ch, stdout);
    ++index;
  } // Decrypt all bytes.
  fflush(stdout);
  fprintf(stderr, "Processed %lld bytes.\n", index);
  exit(0);
}  
```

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