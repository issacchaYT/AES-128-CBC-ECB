#       Advanced Encryption Standard - 128 bits
import os

# Note to self: DONE

# Constants
sbox = [
    [0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76],
    [0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0],
    [0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15],
    [0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75],
    [0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84],
    [0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf],
    [0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8],
    [0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2],
    [0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73],
    [0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb],
    [0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79],
    [0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08],
    [0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a],
    [0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e],
    [0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf],
    [0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16]
]

rCon = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]




def brl(value, amt):  # Bit Rotation Left - Cyclically shift bits to the left and add on right
    for i in range(amt):
        value = (
            value[1:4] + value[0:1]
        )  # Slice rather than index for bytes ([0:1] instead of [0])
    return value



def ecode(value):
    return value.encode("utf-8")

def dcode(value):
    return value.decode("utf-8")


def lookupSub(value: int) -> int:
    return sbox[value >> 4][value & 0x0f]

def invLookupSub(value: int) -> int:
    for i in range(16):
        try:
            j = sbox[i].index(value)
            return (i << 4) | j
        except:
            continue


def pm(a, b):
    product = 0
    for i in range(8):
        if (b & 0x01):
            product ^= a
        high_bit_set = a & 0x80
        a <<= 1
        if high_bit_set:
            a ^= 0x1B
        a &= 0xFF
        b >>= 1
        
    return product


def pad(value):
    pad_amt = 16 - (len(value) % 16)  # How much to pad

    pad = bytes([pad_amt] * pad_amt)

    return value + pad



def removePad(value):
    pad_amt = value[-1]
    return value[:-pad_amt]




def subBytes(block: list[int]) -> list[int]:
    newBlock = []
    for i in range(len(block)):
        newBlock.append(lookupSub(block[i]))
    return newBlock




def shiftRows(block):  # Row rotation
    """
    Bitwise Rotation Left 1 on row 2, 2 on row 3, 3 on row 4
    """
    newBlock = [0 for i in range(16)]
    
    # First 'row' unchanged
    
    for m in range(4):
        for i in range(4):
            newBlock[m + i * 4] = block[(m + 4 * (i + m)) % 16]
    
    return newBlock


def mixColumns(block):
    # Using Rijndael's Galois Field in matrix form
    newBlock = [0 for i in range(16)]
    
    matrix = [[2, 3, 1, 1], [1, 2, 3, 1], [1, 1, 2, 3], [3, 1, 1, 2]]
    
    for i in range(4):
        for m in range(4):
            for n in range(4):
                newBlock[i * 4 + m] ^= pm(matrix[m][n], block[i * 4 + n])
    return newBlock



def addRoundKey(value, key): # As long as both value and key are the same indexing, this works
    return [value[i] ^ key[i] for i in range(len(value))]



def invSubBytes(block: list[int]) -> list[int]:
    
    newBlock = [invLookupSub(block[i]) for i in range(16)]
    
    return newBlock



def invShiftRows(block: list[int]):
    newBlock = [0 for i in range(16)]
    
    for i in range(4):
        for m in range(4):
            newBlock[m + i * 4] = block[(m + i * 4 - m * 4) % 16]
    return newBlock


def invMixColumns(block: list[int]):
    newBlock = [0 for i in range(16)]
    
    matrix = [[14, 11, 13, 9], [9, 14, 11, 13], [13, 9, 14, 11], [11, 13, 9, 14]]
    
    for i in range(4):
        for m in range(4):
            for n in range(4):
                newBlock[i * 4 + m] ^= pm(matrix[m][n], block[i * 4 + n])
    return newBlock


def configKey(key: bytes) -> list[int]:
    
    # Pad key (chop off for > 16 and return for 16)
    if len(key) >= 16:
        return list(key[:16])
    
    
    # If padding needed (key is padded by PKCS7)
    padAmt = 16 - len(key) % 16
    
    if padAmt != 16:
        key = list(key + bytes([padAmt] * padAmt))
    else:
        key = list(key)
    return key 


def ScheduleKey(key: list[int]):
    
    roundKeys = []
    roundKeys.append(key)
    
    
    for i in range(10):
        roundKey = []
        
        prevKey = roundKeys[-1]
        
        firstCol = brl(prevKey[12:], 1) # Last column
        
        firstCol = subBytes(firstCol)
        
        firstCol[0] ^= rCon[i]
        
        firstCol = [(prevKey[:4])[m] ^ firstCol[m] for m in range(4)]
        
        roundKey += firstCol
        
        for m in range(1, 4):
            prevKeyCol = prevKey[m*4 : m*4+4]
    
            col = roundKey[(m-1)*4 : (m-1)*4+4]

            newCol = [prevKeyCol[n] ^ col[n] for n in range(4)]
    
            roundKey += newCol
        
        roundKeys.append(roundKey)
    return roundKeys


def AES_Encrypt(string: str, key: bytes, cbc = False):
    iv = list(os.urandom(16)) if cbc else [0 for i in range(16)]
    ivcopy = list(iv)
    
    roundKey = configKey(key)
    
    roundKeys = ScheduleKey(roundKey)
    
    
    blocks = []
    for i in range(len(string) // 16 + 1):
        if len(string) >= 16:
            bloc = list(ecode(string[:16]))
            string = string[16:]
            
            blocks.append(bloc)
        else:
            bloc = list(pad(ecode(string[:16])))
            blocks.append(bloc)
    
    encrypted_blocks = []
    
    
    for block in blocks:
        # The CBC procedure
        encrypted_block = [block[i] ^ iv[i] for i in range(16)]
        
        encrypted_block = addRoundKey(encrypted_block, roundKeys[0])
        
        # Encryption process
        for i in range(1, 10):
            
            # SubBytes
            encrypted_block = subBytes(encrypted_block)
            
            # ShiftRows
            encrypted_block = shiftRows(encrypted_block)
            
            # MixColumns
            encrypted_block = mixColumns(encrypted_block)
            
            # Add Round Key
            encrypted_block = addRoundKey(encrypted_block, roundKeys[i])
        
            
        # Final Round - Mix Columns is redundant
            
        encrypted_block = subBytes(encrypted_block)
            
        # ShiftRows
        encrypted_block = shiftRows(encrypted_block)
            
        # Add Round Key
        encrypted_block = addRoundKey(encrypted_block, roundKeys[10])
            
        iv = encrypted_block if cbc else [0 for i in range(16)]
        
        encrypted_blocks.append(encrypted_block)
    
    ciphertext = [byte for block in encrypted_blocks for byte in block]
    
    return bytes(ciphertext), bytes(ivcopy) if cbc else None



def AES_Decrypt(ciphertext: bytes, key: bytes, iv: bytes = None, cbc = False) -> str:
    try:
        blocks = []
        plainblocks = []
        
        roundKey = configKey(key)
        roundKeys = ScheduleKey(roundKey)
    
        
        for i in range(len(ciphertext) // 16):
            if len(ciphertext) >= 16:
                block = list(ciphertext[:16])
                blocks.append(block)
                
                ciphertext = ciphertext[16:]
            else:
                return None
                # Ciphertext should be 16 bytes. If any piece is not 16 byte, there's an error.
                
        
        for block in blocks:
            blockcopy = list(block)
            
            block = addRoundKey(block, roundKeys[10])
            
            block = invShiftRows(block)
            
            block = invSubBytes(block)
        
            for i in range(9, 0, -1):
                block = addRoundKey(block, roundKeys[i])
                
                block = invMixColumns(block)
                
                block = invShiftRows(block)
                
                block = invSubBytes(block)
            
            block = addRoundKey(block, roundKeys[0])
            
            
            if iv:
                block = addRoundKey(block, iv)
                iv = list(blockcopy)
            plainblocks.append(block)
        
        
        plaintext = [byte for block in plainblocks for byte in block]
        
        plaintext = removePad(plaintext)
        
        return dcode(bytes(plaintext))
    except Exception as e:
        return f'\033[31mDecryption Error: {e}\033[0m'
    


# YEEEEHAW (thats my sign btw hehe)
