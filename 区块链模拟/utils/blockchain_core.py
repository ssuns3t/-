import hashlib
import time
import json
import base64
# 引入所有算法
from utils.crypto_lib import RSA, DES, AES_Tool, ClassicCipher, MD5_Tool

class Wallet:
    def __init__(self):
        # 初始化时生成 RSA 密钥对
        self.rsa = RSA(key_length=512) # 512位演示速度较快
        # 钱包地址 = 公钥 (n, e) 的 Hash
        self.address = self.generate_address()

    def generate_address(self):
        pub_key_str = f"{self.rsa.n}:{self.rsa.e}"
        return hashlib.sha256(pub_key_str.encode()).hexdigest()

    def sign_message(self, message):
        """
        数字签名核心逻辑：
        1. 计算消息 Hash
        2. 用私钥 d 对 Hash 进行指数运算 (加密)
        Sig = Hash(m)^d mod n
        """
        msg_hash = hashlib.sha256(message.encode()).hexdigest()
        msg_hash_int = int(msg_hash, 16)
        
        # --- 修正开始 ---
        # 直接使用 RSA 私钥进行数学运算，得到整数签名
        # 签名公式：S = H(m)^d mod n
        signature = pow(msg_hash_int, self.rsa.d, self.rsa.n)
        # --- 修正结束 ---
        
        return signature
    def export_to_file(self, filename, password):
        """用 DES 加密私钥并保存"""
        if len(password) < 8: password = password.ljust(8, '0') # DES需要8位密钥
        des = DES()
        
        # 把私钥 d 和 n 拼成字符串
        priv_data = json.dumps({"d": self.rsa.d, "n": self.rsa.n, "e": self.rsa.e})
        
        # DES 加密 (结果是 bit list)
        enc_bits = des.process_data(priv_data.encode(), password[:8], 'encrypt')
        enc_hex = des.bit_list_to_hex(enc_bits)
        
        with open(filename, 'w') as f:
            f.write(enc_hex)
        return True

    @staticmethod
    def import_from_file(filename, password):
        """用 DES 解密文件并恢复钱包"""
        if len(password) < 8: password = password.ljust(8, '0')
        des = DES()
        
        with open(filename, 'r') as f:
            enc_hex = f.read().strip()
            
        try:
            # hex -> bytes -> bits -> DES decrypt -> bytes
            cipher_bytes = bytes.fromhex(enc_hex)
            dec_bits = des.process_data(cipher_bytes, password[:8], 'decrypt')
            
            # 手动转 bytes
            dec_bytes = bytearray()
            for i in range(0, len(dec_bits), 8):
                byte_val = int("".join(map(str, dec_bits[i:i+8])), 2)
                dec_bytes.append(byte_val)
            
            # 去除 padding (DES输出可能带尾部0)
            dec_str = dec_bytes.rstrip(b'\x00').decode('utf-8', errors='ignore')
            data = json.loads(dec_str)
            
            # 重建钱包
            w = Wallet()
            w.rsa.d = data['d']
            w.rsa.n = data['n']
            w.rsa.e = data['e']
            w.address = w.generate_address() # 重算地址
            return w
        except Exception as e:
            print(e)
            return None

class Transaction:
    def __init__(self, sender_wallet, recipient_addr, amount, memo=""):
        self.sender = sender_wallet.address
        self.recipient = recipient_addr
        self.amount = amount
        self.timestamp = time.time()
        self.signature = None
        self.sender_n = sender_wallet.rsa.n
        self.sender_e = sender_wallet.rsa.e
        self.memo = memo
        
        # 【新增】使用 MD5 生成交易 ID (TXID)
        # 将交易核心信息拼接后进行 MD5 运算
        raw_data = f"{self.sender}{self.recipient}{self.amount}{self.timestamp}{self.memo}"
        self.tx_id = MD5_Tool.encrypt(raw_data)

    def to_string(self):
        # 记得把 memo 也加进签名范围，防止被篡改
       return f"{self.sender}{self.recipient}{self.amount}{self.timestamp}{self.memo}"
    def sign_transaction(self, sender_wallet):
        if sender_wallet.address != self.sender:
            raise Exception("无法签名：钱包地址不匹配")
        self.signature = sender_wallet.sign_message(self.to_string())

    @staticmethod
    def verify_transaction(transaction):
        """
        验证签名：
        1. 用发送者公钥 e 解密签名 -> 得到 Hash'
        2. 重新计算交易 Hash
        3. 对比 Hash' == Hash
        """
        if not transaction.signature:
            return False
            
        # 1. 计算原始数据的 Hash
        data_hash = hashlib.sha256(transaction.to_string().encode()).hexdigest()
        data_hash_int = int(data_hash, 16)
        
        # 2. 验证签名 (利用 RSA 原理：Sig^e mod n 应该等于 Hash)
        # 手动实现验证，不依赖 RSA 类实例
        verify_hash_int = pow(transaction.signature, transaction.sender_e, transaction.sender_n)
        
        return verify_hash_int == data_hash_int

class Block:
    def __init__(self, index, transactions, previous_hash):
        self.index = index
        self.transactions = transactions # 交易列表
        self.previous_hash = previous_hash
        self.timestamp = time.time()
        self.nonce = 0 # 随机数
        self.hash = self.calculate_hash()

    def calculate_hash(self):
        # 将区块头所有信息拼接
        tx_str = "".join([t.to_string() for t in self.transactions])
        block_string = f"{self.index}{self.previous_hash}{self.timestamp}{tx_str}{self.nonce}"
        return hashlib.sha256(block_string.encode()).hexdigest()

    def mine_block(self, difficulty, log_callback=None):
        """
        PoW 工作量证明：寻找 nonce 使得 Hash 前 difficulty 位为 0
        """
        target = "0" * difficulty
        while self.hash[:difficulty] != target:
            self.nonce += 1
            self.hash = self.calculate_hash()
            # 每一千次回调一次 UI，避免太卡
            if log_callback and self.nonce % 500 == 0:
                log_callback(self.nonce, self.hash)
        
        if log_callback: log_callback(self.nonce, self.hash)
        return True

class Blockchain:
    def __init__(self):
        self.chain = [self.create_genesis_block()]
        self.difficulty = 3 # 难度 (前3个0)
        self.pending_transactions = [] # 待打包交易池 (Mempool)
        self.mining_reward = 50

    def create_genesis_block(self):
        # 创世区块
        return Block(0, [], "0")

    def get_latest_block(self):
        return self.chain[-1]

    def add_transaction(self, transaction):
        # 验证签名，通过才加入交易池
        if not transaction.sender or not transaction.recipient:
            return False, "地址无效"
        
        if not Transaction.verify_transaction(transaction):
            return False, "❌ 签名验证失败！交易非法"
            
        self.pending_transactions.append(transaction)
        return True, "✅ 签名验证通过，已加入交易池"

    def mine_pending_transactions(self, miner_address, log_callback=None):
        # 创建新区块
        new_block = Block(len(self.chain), self.pending_transactions, self.get_latest_block().hash)
        
        # 开始挖矿 (PoW)
        new_block.mine_block(self.difficulty, log_callback)
        
        # 挖矿成功，上链
        self.chain.append(new_block)
        
        # 重置交易池 (实际会发奖励，这里简化)
        self.pending_transactions = []
        return new_block
        
    def is_chain_valid(self):
        """
        完整性校验：遍历所有区块，检查 Hash 链接
        """
        for i in range(1, len(self.chain)):
            current = self.chain[i]
            previous = self.chain[i-1]
            
            # 1. 检查当前区块数据是否被篡改 (重算 Hash)
            if current.hash != current.calculate_hash():
                return False, f"区块 #{i} 数据被篡改！"
                
            # 2. 检查链条是否断裂 (当前 prev_hash == 上一个 hash)
            if current.previous_hash != previous.hash:
                return False, f"区块 #{i} 与前一个区块链接断裂！"
                
        return True, "区块链数据完整，未被篡改。"