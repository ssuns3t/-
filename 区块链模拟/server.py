from flask import Flask, render_template, request, jsonify, session
import json
import time
import hashlib
from utils.blockchain_core import Blockchain, Wallet, Transaction
# 引入 DES 类用于私钥加密
from utils.crypto_lib import AES_Tool, RSA, MD5_Tool, DES

app = Flask(__name__)
app.secret_key = 'crypto_sim_key_secret'

blockchain = Blockchain()

# --- 辅助函数：复用你 blockchain_core.py 中的 DES 逻辑 ---
def encrypt_priv_key(key_json_str, password):
    """使用 DES 加密私钥 JSON 字符串"""
    if len(password) < 8: 
        password = password.ljust(8, '0')
    des = DES()
    # DES 加密 (得到 bit list)
    enc_bits = des.process_data(key_json_str.encode(), password[:8], 'encrypt')
    # 转为 Hex 字符串方便传输
    enc_hex = des.bit_list_to_hex(enc_bits)
    return enc_hex

def decrypt_priv_key(enc_hex, password):
    """使用 DES 解密 Hex 字符串，还原私钥 JSON"""
    if len(password) < 8: 
        password = password.ljust(8, '0')
    des = DES()
    
    # Hex -> Bytes
    cipher_bytes = bytes.fromhex(enc_hex)
    # DES 解密 (得到 bit list)
    dec_bits = des.process_data(cipher_bytes, password[:8], 'decrypt')
    
    # Bits -> Bytes (手动转换，逻辑参考 blockchain_core.py)
    dec_bytes = bytearray()
    for i in range(0, len(dec_bits), 8):
        byte_val = int("".join(map(str, dec_bits[i:i+8])), 2)
        dec_bytes.append(byte_val)
    
    # 去除 padding
    dec_str = dec_bytes.rstrip(b'\x00').decode('utf-8', errors='ignore')
    return json.loads(dec_str)

def get_current_wallet():
    if 'wallet_key' not in session:
        return None
    key_data = session['wallet_key']
    w = Wallet() 
    w.rsa.d = key_data['d']
    w.rsa.n = key_data['n']
    w.rsa.e = key_data['e']
    w.address = w.generate_address()
    return w

# --- 路由 ---
@app.route('/')
def index():
    return render_template('index.html')

# --- API：创建钱包 (带 DES 加密) ---
@app.route('/api/wallet/create', methods=['POST'])
def create_wallet():
    data = request.json
    password = data.get('password')
    
    if not password:
        return jsonify({"status": "error", "message": "必须设置保险箱密码！"})

    # 1. 生成 RSA 密钥
    new_wallet = Wallet()
    
    # 2. 准备原始 JSON
    private_key_raw = json.dumps({
        "d": new_wallet.rsa.d,
        "n": new_wallet.rsa.n,
        "e": new_wallet.rsa.e
    })
    
    # 3. 使用 DES 加密
    try:
        encrypted_keystore = encrypt_priv_key(private_key_raw, password)
    except Exception as e:
        return jsonify({"status": "error", "message": f"DES加密失败: {str(e)}"})
    
    return jsonify({
        "status": "success",
        "address": new_wallet.address,
        "keystore": encrypted_keystore, # 返回加密后的字符串
        "message": "钱包创建成功！私钥已通过 DES 加密。"
    })

# --- API：解锁钱包 (解密验证) ---
@app.route('/api/wallet/unlock', methods=['POST'])
def unlock_wallet():
    data = request.json
    keystore_hex = data.get('keystore')
    password = data.get('password')
    
    if not keystore_hex or not password:
        return jsonify({"status": "error", "message": "请填写完整的 Keystore 和密码"})

    try:
        # 1. 尝试使用 DES 解密
        key_data = decrypt_priv_key(keystore_hex, password)
        
        # 2. 验证解密出来的 JSON 结构对不对
        if not isinstance(key_data, dict) or not all(k in key_data for k in ("d", "n", "e")):
            raise ValueError("解密结果格式错误")
            
        # 3. 存入 Session
        session['wallet_key'] = key_data
        
        # 4. 恢复钱包对象以获取地址
        w = get_current_wallet()
        
        return jsonify({
            "status": "success",
            "address": w.address,
            "message": "密码正确，钱包已解锁"
        })
    except Exception as e:
        print(e)
        return jsonify({"status": "error", "message": "解锁失败：密码错误或 Keystore 损坏"})

# --- 以下 API 保持不变 ---
@app.route('/api/chain', methods=['GET'])
def get_chain():
    chain_data = []
    for block in blockchain.chain:
        txs = []
        for tx in block.transactions:
            tx_id = getattr(tx, "tx_id", "Old_Ver")
            txs.append({
                "tx_id": tx_id, "sender": tx.sender, "recipient": tx.recipient,
                "amount": tx.amount, "memo": tx.memo
            })
        chain_data.append({
            "index": block.index, "timestamp": block.timestamp,
            "hash": block.hash, "prev_hash": block.previous_hash,
            "nonce": block.nonce, "transactions": txs
        })
    return jsonify(chain_data)

@app.route('/api/transact', methods=['POST'])
def send_transaction():
    sender_wallet = get_current_wallet()
    if not sender_wallet:
        return jsonify({"status": "error", "message": "请先导入私钥解锁钱包"})
    
    data = request.json
    # ...交易逻辑保持不变...
    recipient = data.get('recipient')
    amount = data.get('amount')
    memo = data.get('memo', '')
    aes_key = data.get('aes_key', '')
    
    final_memo = memo
    if memo and aes_key:
        try:
            key_bytes = aes_key.encode().ljust(16, b'\0')[:16]
            aes = AES_Tool(key_bytes)
            enc_bytes = aes.encrypt(memo.encode())
            final_memo = "[AES] " + enc_bytes.hex().upper()
        except Exception as e:
            return jsonify({"status": "error", "message": f"AES加密失败: {str(e)}"})

    try:
        tx = Transaction(sender_wallet, recipient, amount, final_memo)
        tx.sign_transaction(sender_wallet)
        success, msg = blockchain.add_transaction(tx)
        if success:
            return jsonify({"status": "success", "tx_id": tx.tx_id, "message": "交易已广播"})
        else:
            return jsonify({"status": "error", "message": msg})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

@app.route('/api/mine', methods=['GET'])
def mine():
    miner_wallet = get_current_wallet()
    if not miner_wallet:
        return jsonify({"status": "error", "message": "需要连接钱包才能接收挖矿奖励"})
    
    if not blockchain.pending_transactions:
        return jsonify({"status": "error", "message": "内存池为空"})
    
    new_block = blockchain.mine_pending_transactions(miner_wallet.address)
    return jsonify({
        "status": "success",
        "block_index": new_block.index, "block_hash": new_block.hash, "nonce": new_block.nonce
    })

# --- 新增 API：生成签名 (用于演示) ---
@app.route('/api/sign_msg', methods=['POST'])
def sign_msg():
    # 获取当前登录的钱包
    signer_wallet = get_current_wallet()
    if not signer_wallet:
        return jsonify({"status": "error", "message": "请先解锁钱包以获取私钥"})
    
    data = request.json
    msg = data.get('message')
    
    if not msg:
        return jsonify({"status": "error", "message": "请输入要签名的消息"})

    try:
        # 1. 使用钱包私钥进行签名 (返回的是长整数)
        signature_int = signer_wallet.sign_message(msg)
        
        # 2. 返回签名和公钥信息 (转为字符串防止前端精度丢失)
        return jsonify({
            "status": "success",
            "signature": str(signature_int),       # 签名 S
            "pub_e": str(signer_wallet.rsa.e),     # 公钥 E
            "pub_n": hex(signer_wallet.rsa.n),     # 公钥 N (Hex格式)
            "message": "签名生成成功！"
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

# --- 改进版 API：验证签名 (返回详细的解密对比数据) ---
@app.route('/api/verify_msg', methods=['POST'])
def verify_msg():
    data = request.json
    msg = data.get('message')
    signature = data.get('signature') 
    pub_e = data.get('pub_e')
    pub_n = data.get('pub_n')
    
    try:
        sig_int = int(signature)
        e_int = int(pub_e)
        n_int = int(pub_n, 16)
        
        # 1. 模拟接收方计算明文摘要 (Hash)
        msg_hash = hashlib.sha256(msg.encode()).hexdigest()
        msg_hash_int = int(msg_hash, 16)
        
        # 2. 模拟接收方用公钥解密签名 ( S^e mod n )
        # 这是 RSA 签名的逆过程，如果解密出来的数字等于 Hash，说明签名有效
        decrypted_hash_int = pow(sig_int, e_int, n_int)
        
        # 转成 16 进制字符串方便前端展示
        decrypted_hash_hex = hex(decrypted_hash_int)[2:]
        
        # 验证是否匹配
        is_valid = (decrypted_hash_int == msg_hash_int)
        
        return jsonify({
            "status": "success",
            "valid": is_valid,
            "calc_hash": msg_hash,           # 消息算出来的 Hash
            "decrypted_hash": decrypted_hash_hex # 签名解出来的 Hash
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})
    
# --- 新增：获取系统实时状态 ---
@app.route('/api/status', methods=['GET'])
def get_status():
    last_block = blockchain.get_latest_block()
    return jsonify({
        "difficulty": blockchain.difficulty,
        "pending_count": len(blockchain.pending_transactions), # 实时获取交易池数量
        "height": len(blockchain.chain),
        "last_block_time": last_block.timestamp
    })

# --- 新增功能模块：攻击与防御演示 ---

# 1. 【攻击】模拟黑客篡改数据
@app.route('/api/hack/tamper', methods=['POST'])
def tamper_data():
    data = request.json
    block_idx = int(data.get('block_idx'))
    tx_idx = int(data.get('tx_idx', 0)) # 默认篡改第0笔交易
    new_amount = data.get('new_amount')
    
    try:
        if block_idx >= len(blockchain.chain):
            return jsonify({"status": "error", "message": "区块不存在"})
            
        target_block = blockchain.chain[block_idx]
        
        if not target_block.transactions:
            return jsonify({"status": "error", "message": "该区块没有交易可篡改"})
            
        # --- 核心篡改逻辑 ---
        # 直接修改对象属性，但不重新计算 Hash
        # 这会导致 calculate_hash() != self.hash
        target_block.transactions[tx_idx].amount = new_amount
        
        return jsonify({
            "status": "success",
            "message": f"入侵成功！区块 #{block_idx} 的交易金额已被修改为 {new_amount} Coin (数据指纹已失效)"
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

# 2. 【防御】区块链完整性校验 (Audit)
@app.route('/api/chain/validate', methods=['GET'])
def validate_chain():
    broken_blocks = []
    
    for i, block in enumerate(blockchain.chain):
        # 1. 检查数据是否被修改 (重算 Hash 对比 存储的 Hash)
        recalculated_hash = block.calculate_hash()
        if block.hash != recalculated_hash:
            broken_blocks.append({
                "index": i,
                "reason": "数据篡改 (Hash Mismatch)",
                "stored_hash": block.hash,
                "actual_hash": recalculated_hash
            })
            continue # 如果数据坏了，后面链条肯定也断了
            
        # 2. 检查链条是否断裂 (Previous Hash)
        if i > 0:
            prev_block = blockchain.chain[i-1]
            if block.previous_hash != prev_block.hash:
                broken_blocks.append({
                    "index": i,
                    "reason": "链条断裂 (Broken Link)",
                    "expected_prev": prev_block.hash,
                    "actual_prev": block.previous_hash
                })

    if not broken_blocks:
        return jsonify({"status": "valid", "message": "区块链数据完整，未发现篡改痕迹。"})
    else:
        return jsonify({
            "status": "invalid", 
            "message": "警告！检测到区块链被篡改！",
            "errors": broken_blocks
        })

# 3. 【解密】AES 备注解密工具
# 3. 【解密】AES 备注解密工具 (已修复 Padding 问题)
@app.route('/api/tool/decrypt', methods=['POST'])
def decrypt_tool():
    data = request.json
    ciphertext_hex = data.get('ciphertext', '')
    key_str = data.get('key', '')
    
    # 1. 清洗输入格式，去掉可能存在的 [AES] 前缀
    if ciphertext_hex.startswith("[AES] "):
        ciphertext_hex = ciphertext_hex.replace("[AES] ", "").strip()
        
    try:
        # 2. 准备密钥 (必须与加密时完全一致：UTF-8编码，不足补0，截取前16位)
        key_bytes = key_str.encode().ljust(16, b'\0')[:16]
        aes = AES_Tool(key_bytes)
        
        # 3. Hex 转 Bytes
        try:
            cipher_bytes = bytes.fromhex(ciphertext_hex)
        except:
            return jsonify({"status": "error", "message": "密文格式错误，不是有效的 Hex 字符串"})

        # 4. 执行解密
        # 【修正点】: 直接传入 cipher_bytes 即可。
        # crypto_lib.py 中的 decrypt 会自动提取前16字节作为 IV，后面作为密文。
        decrypted_bytes = aes.decrypt(cipher_bytes)
        
        # 5. 处理结果
        # 检查是否是底层库返回的错误信息 (你的 crypto_lib 在失败时会返回 bytes 类型的错误提示)
        if decrypted_bytes.startswith(b"[Error]"):
            return jsonify({"status": "error", "message": "解密失败：Padding错误 (请检查密钥是否正确)"})
            
        # 转为字符串
        plaintext = decrypted_bytes.decode('utf-8')
        return jsonify({"status": "success", "plaintext": plaintext})

    except Exception as e:
        return jsonify({"status": "error", "message": f"解密异常: {str(e)}"})

if __name__ == '__main__':
    app.run(debug=True, port=5000)