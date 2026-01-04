# ==========================================
# 密码算法实训综合系统
# 整合了：移位密码、单表置换密码、数论算法、DES、AES、RSA
# ==========================================

import math
import random
import time
import os
import sys
from typing import List
from Crypto.Cipher import AES as PyCryptoAES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes
import hashlib

# ==========================================
# 模块1：移位密码和单表置换密码
# ==========================================
class ClassicCipher:
    def __init__(self):
        self.PLAIN_UP = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        self.CIPHER_UP = "QRGAWZMBPTFJCXDSULHEVOIYNK"
        
        # 构造映射表
        self.encrypt_map = {}
        self.decrypt_map = {}
        for p, c in zip(self.PLAIN_UP, self.CIPHER_UP):
            self.encrypt_map[p] = c
            self.encrypt_map[p.lower()] = c.lower()
            self.decrypt_map[c] = p
            self.decrypt_map[c.lower()] = p.lower()
    
    def caesar_encrypt(self, text, key):
        res = ""
        for ch in text:
            if ch.isalpha():
                base = 'A' if ch.isupper() else 'a'
                res += chr((ord(ch) - ord(base) + key) % 26 + ord(base))
            else:
                res += ch
        return res
    
    def caesar_decrypt(self, text, key):
        return self.caesar_encrypt(text, -key)
    
    def subst_encrypt(self, text):
        res = []
        for ch in text:
            res.append(self.encrypt_map.get(ch, ch))
        return "".join(res)
    
    def subst_decrypt(self, text):
        res = []
        for ch in text:
            res.append(self.decrypt_map.get(ch, ch))
        return "".join(res)


# ==========================================
# 模块2：数论算法
# ==========================================
class NumberTheory:
    @staticmethod
    def gcd(a: int, b: int):
        a, b = abs(a), abs(b)
        while b:
            a, b = b, a % b
        return a
    
    @staticmethod
    def extended_gcd(a: int, b: int):
        if b == 0:
            return (a, 1, 0)
        else:
            g, x1, y1 = NumberTheory.extended_gcd(b, a % b)
            x = y1
            y = x1 - (a // b) * y1
            return (g, x, y)
    
    @staticmethod
    def gf256_mul_hex(h1: str, h2: str):
        a = int(h1, 16) if isinstance(h1, str) else int(h1)
        b = int(h2, 16) if isinstance(h2, str) else int(h2)
        res = 0
        mod_poly = 0x11b
        for _ in range(8):
            if b & 1:
                res ^= a
            b >>= 1
            carry = a & 0x80
            a <<= 1
            a &= 0xFF
            if carry:
                a ^= (mod_poly & 0xFF)
        return format(res, '02x')
    
    @staticmethod
    def crt_simple(residues, moduli):
        M = 1
        for m in moduli:
            M *= m
        
        x = 0
        for ai, mi in zip(residues, moduli):
            Mi = M // mi
            inv = pow(Mi, -1, mi)
            x += ai * Mi * inv
        
        return x % M
    
    @staticmethod
    def is_prime(n):
        if n <= 1:
            return False
        for i in range(2, int(n**0.5) + 1):
            if n % i == 0:
                return False
        return True
    
    @staticmethod
    def sieve_primes(N: int) -> List[int]:
        if N < 2:
            return []
        is_prime_arr = [True] * (N + 1)
        is_prime_arr[0] = is_prime_arr[1] = False
        limit = int(math.isqrt(N))
        for p in range(2, limit + 1):
            if is_prime_arr[p]:
                start = p * p
                for multiple in range(start, N + 1, p):
                    is_prime_arr[multiple] = False
        return [i for i, val in enumerate(is_prime_arr) if val]


# ==========================================
# 模块3：DES算法
# ==========================================
class DES:
    def __init__(self):
        self.IP_TABLE = [
            58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
            62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
            57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
            61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7
        ]
        
        self.IP_INV_TABLE = [
            40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
            38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
            36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
            34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25
        ]
        
        self.E_TABLE = [
            32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9,
            8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
            16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
            24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1
        ]
        
        self.P_TABLE = [
            16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
            2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25
        ]
        
        self.PC1_TABLE = [
            57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2,
            59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36, 63, 55, 47, 39,
            31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37,
            29, 21, 13, 5, 28, 20, 12, 4
        ]
        
        self.PC2_TABLE = [
            14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4,
            26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40,
            51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32
        ]
        
        self.SHIFT_SCHEDULE = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]
        
        self.S_BOXES = [
            [[14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
             [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
             [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
             [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13]],
            [[15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
             [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
             [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
             [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9]],
            [[10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
             [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
             [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
             [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12]],
            [[7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
             [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
             [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
             [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14]],
            [[2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
             [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
             [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
             [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3]],
            [[12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
             [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
             [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
             [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13]],
            [[4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
             [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
             [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
             [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12]],
            [[13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
             [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
             [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
             [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11]]
        ]
    
    def bin_list_to_int(self, bin_list):
        res = 0
        for bit in bin_list:
            res = (res << 1) | bit
        return res
    
    def int_to_bin_list(self, num, length):
        return [(num >> i) & 1 for i in range(length - 1, -1, -1)]
    
    def permute(self, data_list, table):
        return [data_list[i - 1] for i in table]
    
    def generate_subkeys(self, key_64bit):
        k56 = self.permute(key_64bit, self.PC1_TABLE)
        c = k56[:28]
        d = k56[28:]
        subkeys = []
        for shift in self.SHIFT_SCHEDULE:
            c = c[shift:] + c[:shift]
            d = d[shift:] + d[:shift]
            cd = c + d
            k48 = self.permute(cd, self.PC2_TABLE)
            subkeys.append(k48)
        return subkeys
    
    def f_function(self, right_data_32, subkey_48):
        expanded = self.permute(right_data_32, self.E_TABLE)
        xored = [b ^ k for b, k in zip(expanded, subkey_48)]
        s_output = []
        for i in range(8):
            block = xored[i*6 : (i+1)*6]
            row = (block[0] << 1) + block[5]
            col = self.bin_list_to_int(block[1:5])
            val = self.S_BOXES[i][row][col]
            s_output.extend(self.int_to_bin_list(val, 4))
        return self.permute(s_output, self.P_TABLE)
    
    def des_crypt(self, data_64, subkeys):
        data = self.permute(data_64, self.IP_TABLE)
        l, r = data[:32], data[32:]
        for subkey in subkeys:
            l_next = r
            f_res = self.f_function(r, subkey)
            r_next = [a ^ b for a, b in zip(l, f_res)]
            l, r = l_next, r_next
        combined = r + l
        cipher = self.permute(combined, self.IP_INV_TABLE)
        return cipher
    
    def process_data(self, data_bytes, key_str, mode='encrypt'):
        if len(key_str) < 8:
            key_str = key_str.ljust(8, '0')
        key_bytes = key_str.encode('utf-8')[:8]
        key_bits = []
        for b in key_bytes:
            key_bits.extend(self.int_to_bin_list(b, 8))
        
        keys = self.generate_subkeys(key_bits)
        if mode == 'decrypt':
            keys = keys[::-1]
        
        bits_stream = []
        for b in data_bytes:
            bits_stream.extend(self.int_to_bin_list(b, 8))
        
        remainder = len(bits_stream) % 64
        if remainder != 0:
            padding_len = 64 - remainder
            bits_stream.extend([0] * padding_len)
        
        result_bits = []
        for i in range(0, len(bits_stream), 64):
            block = bits_stream[i : i+64]
            processed_block = self.des_crypt(block, keys)
            result_bits.extend(processed_block)
        return result_bits
    
    def bit_list_to_hex(self, bit_list):
        hex_str = ""
        for i in range(0, len(bit_list), 4):
            chunk = bit_list[i:i+4]
            val = self.bin_list_to_int(chunk)
            hex_str += format(val, 'X')
        return hex_str


# ==========================================
# 模块4：AES算法
# ==========================================
class AES_Tool:
    def __init__(self, key):
        self.key = key
        self.mode = PyCryptoAES.MODE_CBC
        self.block_size = 16
    
    def encrypt(self, plaintext):
        iv = get_random_bytes(self.block_size)
        cipher = PyCryptoAES.new(self.key, self.mode, iv)
        padded_data = pad(plaintext, self.block_size, style='pkcs7')
        ciphertext = cipher.encrypt(padded_data)
        return iv + ciphertext
    
    def decrypt(self, ciphertext_with_iv):
        iv = ciphertext_with_iv[:self.block_size]
        actual_ciphertext = ciphertext_with_iv[self.block_size:]
        cipher = PyCryptoAES.new(self.key, self.mode, iv)
        padded_plaintext = cipher.decrypt(actual_ciphertext)
        try:
            return unpad(padded_plaintext, self.block_size, style='pkcs7')
        except ValueError:
            return b"[Error] Padding is incorrect."


# ==========================================
# 模块5：RSA算法
# ==========================================
def is_prime_miller_rabin(n, k=40):
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False
    
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    
    for _ in range(k):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def generate_large_prime(bits=512):
    while True:
        num = random.getrandbits(bits)
        if num % 2 == 0:
            num += 1
        if is_prime_miller_rabin(num):
            return num


def mod_inverse(e, phi):
    def extended_gcd(a, b):
        if a == 0:
            return b, 0, 1
        else:
            g, y, x = extended_gcd(b % a, a)
            return g, x - (b // a) * y, y
    
    g, x, y = extended_gcd(e, phi)
    if g != 1:
        raise Exception('modular inverse does not exist')
    else:
        return x % phi


class RSA:
    def __init__(self, key_length=1024):
        print("正在生成RSA密钥对...")
        self.p = generate_large_prime(key_length // 2)
        self.q = generate_large_prime(key_length // 2)
        print("素数生成成功")
        
        self.n = self.p * self.q
        self.phi = (self.p - 1) * (self.q - 1)
        
        self.e = 65537
        while NumberTheory.gcd(self.e, self.phi) != 1:
            self.e = random.randrange(1, self.phi)
        
        self.d = mod_inverse(self.e, self.phi)
    
    def encrypt(self, message):
        m_int = int.from_bytes(message.encode('utf-8'), byteorder='big')
        if m_int >= self.n:
            raise ValueError("消息太长，无法直接加密")
        c_int = pow(m_int, self.e, self.n)
        return c_int
    
    def decrypt(self, ciphertext_int):
        m_int = pow(ciphertext_int, self.d, self.n)
        message_bytes = m_int.to_bytes((m_int.bit_length() + 7) // 8, byteorder='big')
        return message_bytes.decode('utf-8')


# ==========================================
# 交互式菜单系统
# ==========================================
def clear_screen():
    os.system('cls' if os.name == 'nt' else 'clear')


def wait_key():
    input("\n[按回车键继续...]")


def menu_classic_cipher():
    """古典密码模块菜单"""
    cipher = ClassicCipher()
    while True:
        clear_screen()
        print("\n" + "="*50)
        print("【模块1】古典密码系统")
        print("="*50)
        print("1 - 移位密码加密 (凯撒密码)")
        print("2 - 移位密码解密")
        print("3 - 单表置换密码加密")
        print("4 - 单表置换密码解密")
        print("0 - 返回主菜单")
        print("="*50)
        
        choice = input("请选择功能 (0-4): ").strip()
        
        if choice == "0":
            break
        
        text = input("请输入内容: ").strip()
        
        if choice in ["1", "2"]:
            try:
                key = int(input("请输入密钥 (整数): "))
                if choice == "1":
                    print(f"\n加密结果: {cipher.caesar_encrypt(text, key)}")
                else:
                    print(f"\n解密结果: {cipher.caesar_decrypt(text, key)}")
            except ValueError:
                print("密钥必须是整数！")
        
        elif choice == "3":
            print(f"\n加密结果: {cipher.subst_encrypt(text)}")
        
        elif choice == "4":
            print(f"\n解密结果: {cipher.subst_decrypt(text)}")
        
        else:
            print("无效选择！")
        
        wait_key()


def menu_number_theory():
    """数论算法模块菜单"""
    nt = NumberTheory()
    while True:
        clear_screen()
        print("\n" + "="*50)
        print("【模块2】数论算法")
        print("="*50)
        print("1 - 计算最大公约数 gcd(a, b)")
        print("2 - 扩展欧几里得算法")
        print("3 - GF(2^8) 乘法 (十六进制输入)")
        print("4 - 中国剩余定理")
        print("5 - 素性判定")
        print("6 - 爱拉托斯特尼筛法")
        print("0 - 返回主菜单")
        print("="*50)
        
        choice = input("请选择功能 (0-6): ").strip()
        
        if choice == "0":
            break
        
        elif choice == "1":
            a = int(input("输入 a: "))
            b = int(input("输入 b: "))
            print(f"\ngcd({a}, {b}) = {nt.gcd(a, b)}")
        
        elif choice == "2":
            a = int(input("输入 a: "))
            b = int(input("输入 b: "))
            g, x, y = nt.extended_gcd(a, b)
            print(f"\ngcd = {g}, x = {x}, y = {y}")
            print(f"验证: {a}*{x} + {b}*{y} = {a*x + b*y}")
        
        elif choice == "3":
            h1 = input("输入第一个十六进制数: ").strip()
            h2 = input("输入第二个十六进制数: ").strip()
            print(f"\n结果: {nt.gf256_mul_hex(h1, h2)}")
        
        elif choice == "4":
            rstr = input("输入余数 (逗号分隔): ").strip()
            mstr = input("输入模数 (逗号分隔): ").strip()
            residues = [int(x) for x in rstr.split(',') if x.strip()]
            moduli = [int(x) for x in mstr.split(',') if x.strip()]
            try:
                ans = nt.crt_simple(residues, moduli)
                print(f"\n最小非负解 x = {ans}")
            except Exception as e:
                print(f"\n错误: {e}")
        
        elif choice == "5":
            n = int(input("输入整数: "))
            print(f"\n{n} {'是素数' if nt.is_prime(n) else '不是素数'}")
        
        elif choice == "6":
            N = int(input("输入 N: "))
            primes = nt.sieve_primes(N)
            print(f"\n小于等于 {N} 的素数: {primes}")
        
        else:
            print("无效选择！")
        
        wait_key()


def menu_des():
    """DES算法模块菜单"""
    des = DES()
    while True:
        clear_screen()
        print("\n" + "="*50)
        print("【模块3】DES加密算法")
        print("="*50)
        print("1 - 字符串加密")
        print("2 - 字符串解密")
        print("0 - 返回主菜单")
        print("="*50)
        
        choice = input("请选择功能 (0-2): ").strip()
        
        if choice == "0":
            break
        
        elif choice == "1":
            plaintext = input("请输入明文: ").strip()
            key = input("请输入密钥 (建议8字符): ").strip() or "12345678"
            
            enc_bits = des.process_data(plaintext.encode('utf-8'), key, 'encrypt')
            hex_res = des.bit_list_to_hex(enc_bits)
            
            print(f"\n明文: {plaintext}")
            print(f"密钥: {key}")
            print(f"密文 (Hex): {hex_res}")
        
        elif choice == "2":
            hex_cipher = input("请输入密文 (十六进制): ").strip()
            key = input("请输入密钥: ").strip() or "12345678"
            
            try:
                cipher_bytes = bytes.fromhex(hex_cipher)
                dec_bits = des.process_data(cipher_bytes, key, 'decrypt')
                
                dec_bytes = bytearray()
                for i in range(0, len(dec_bits), 8):
                    dec_bytes.append(des.bin_list_to_int(dec_bits[i:i+8]))
                
                decoded_text = dec_bytes.rstrip(b'\x00').decode('utf-8', errors='ignore')
                
                print(f"\n密文 (Hex): {hex_cipher}")
                print(f"密钥: {key}")
                print(f"解密结果: {decoded_text}")
            except Exception as e:
                print(f"\n解密失败: {e}")
        
        else:
            print("无效选择！")
        
        wait_key()


def menu_aes():
    """AES算法模块菜单"""
    while True:
        clear_screen()
        print("\n" + "="*50)
        print("【模块4】AES加密算法")
        print("="*50)
        print("1 - 字符串加密演示")
        print("2 - 文件加解密")
        print("0 - 返回主菜单")
        print("="*50)
        
        choice = input("请选择功能 (0-2): ").strip()
        
        if choice == "0":
            break
        
        elif choice == "1":
            user_input = input("请输入要加密的字符串: ").strip()
            if not user_input:
                user_input = "Hello AES"
            
            key = get_random_bytes(16)
            aes = AES_Tool(key)
            
            print(f"\n[密钥]: {key.hex().upper()}")
            
            data_bytes = user_input.encode('utf-8')
            encrypted_data = aes.encrypt(data_bytes)
            print(f"[密文 (Hex)]: {encrypted_data.hex().upper()}")
            
            decrypted_bytes = aes.decrypt(encrypted_data)
            print(f"[解密结果]: {decrypted_bytes.decode('utf-8')}")
            
            if decrypted_bytes.decode('utf-8') == user_input:
                print("\n>> 验证成功：解密内容与原文一致")
        
        elif choice == "2":
            file_path = input("请输入文件路径: ").strip().strip('"')
            
            if not os.path.exists(file_path):
                print(f"错误: 找不到文件 '{file_path}'")
                wait_key()
                continue
            
            key = get_random_bytes(16)
            aes = AES_Tool(key)
            
            try:
                with open(file_path, "rb") as f:
                    plaintext = f.read()
                
                print(f"正在加密文件 ({len(plaintext)/1024:.2f} KB)...")
                start_t = time.time()
                enc_data = aes.encrypt(plaintext)
                
                dir_name, base_name = os.path.split(file_path)
                enc_filename = os.path.join(dir_name, "enc_" + base_name)
                
                with open(enc_filename, "wb") as f:
                    f.write(enc_data)
                
                print(f"[成功] 文件加密完成！")
                print(f"       保存路径: {enc_filename}")
                print(f"       耗时: {time.time()-start_t:.6f}s")
                
                do_decrypt = input("\n是否立即解密验证? (y/n): ").strip().lower()
                if do_decrypt == 'y':
                    with open(enc_filename, "rb") as f:
                        cipher_data = f.read()
                    
                    dec_data = aes.decrypt(cipher_data)
                    dec_filename = os.path.join(dir_name, "dec_" + base_name)
                    
                    with open(dec_filename, "wb") as f:
                        f.write(dec_data)
                    
                    print(f"[成功] 文件解密完成！")
                    print(f"       保存路径: {dec_filename}")
                    
                    if dec_data == plaintext:
                        print("       >> 验证通过：解密后的文件与原文件完全一致")
                    else:
                        print("       >> 警告：解密内容与原文件不匹配！")
            
            except Exception as e:
                print(f"操作失败: {e}")
        
        else:
            print("无效选择！")
        
        wait_key()


def menu_rsa():
    """RSA算法模块菜单"""
    while True:
        clear_screen()
        print("\n" + "="*50)
        print("【模块5】RSA公钥加密算法")
        print("="*50)
        print("1 - 生成密钥对并加解密演示")
        print("0 - 返回主菜单")
        print("="*50)
        
        choice = input("请选择功能 (0-1): ").strip()
        
        if choice == "0":
            break
        
        elif choice == "1":
            rsa = RSA(key_length=1024)
            
            print(f"\n第一个素数 p = {hex(rsa.p).upper()[2:]}")
            print(f"第二个素数 q = {hex(rsa.q).upper()[2:]}")
            print(f"素数乘积 n = {hex(rsa.n).upper()[2:]}")
            print(f"公钥 e = {rsa.e}")
            print(f"私钥 d = {hex(rsa.d).upper()[2:]}")
            
            msg = input("\n输入要加密的消息: ").strip()
            if not msg:
                msg = "Hello RSA"
            
            try:
                ciphertext = rsa.encrypt(msg)
                print(f"\n加密密文 c = {hex(ciphertext).upper()[2:]}")
                
                decrypted_msg = rsa.decrypt(ciphertext)
                print(f"解密结果 m' = {decrypted_msg}")
                
                if decrypted_msg == msg:
                    print("\n>> 验证成功：解密内容与原文一致")
            
            except Exception as e:
                print(f"\n操作失败: {e}")
        
        else:
            print("无效选择！")
        
        wait_key()


def main_menu():
    """主菜单"""
    while True:
        clear_screen()
        print("\n" + "="*60)
        print("          密码算法实训 - 综合系统")
        print("="*60)
        print("1 - 【模块1】古典密码 (移位密码、单表置换密码)")
        print("2 - 【模块2】数论算法 (GCD、扩展欧几里得、CRT、素性判定)")
        print("3 - 【模块3】DES加密算法")
        print("4 - 【模块4】AES加密算法")
        print("5 - 【模块5】RSA公钥加密算法")
        print("0 - 退出系统")
        print("="*60)
        
        choice = input("\n请选择模块 (0-5): ").strip()
        
        if choice == "0":
            print("\n感谢使用！再见！")
            sys.exit(0)
        
        elif choice == "1":
            menu_classic_cipher()
        
        elif choice == "2":
            menu_number_theory()
        
        elif choice == "3":
            menu_des()
        
        elif choice == "4":
            menu_aes()
        
        elif choice == "5":
            menu_rsa()
        
        else:
            print("\n无效选择，请重新输入！")
            time.sleep(1)


if __name__ == "__main__":
    try:
        main_menu()
    except KeyboardInterrupt:
        print("\n\n程序被中断。再见！")
        sys.exit(0)

# 在 crypto_lib.py 末尾加入以下类

class MD5_Tool:
    """
    MD5 哈希算法封装
    虽然 MD5 已不再安全，但在旧系统中常用于校验文件完整性或生成短 ID
    """
    @staticmethod
    def encrypt(text):
        if isinstance(text, str):
            text = text.encode('utf-8')
        return hashlib.md5(text).hexdigest()