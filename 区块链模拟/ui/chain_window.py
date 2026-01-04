import sys
import time
import json
from PyQt5.QtWidgets import (QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, 
                             QPushButton, QLabel, QTabWidget, QTextEdit, 
                             QLineEdit, QFormLayout, QGroupBox, QProgressBar, 
                             QMessageBox, QSplitter, QTableWidget, QTableWidgetItem,
                             QHeaderView, QComboBox, QInputDialog, QCheckBox, 
                             QFileDialog, QApplication, QGridLayout) 
from PyQt5.QtCore import Qt, QThread, pyqtSignal
from PyQt5.QtGui import QFont
import qdarkstyle

# 引入所有算法库
from utils.blockchain_core import Wallet, Transaction, Blockchain
from utils.crypto_lib import AES_Tool, ClassicCipher, DES, RSA

# 挖矿线程
class MiningThread(QThread):
    log_signal = pyqtSignal(str) 
    finished_signal = pyqtSignal(object) 

    def __init__(self, blockchain, miner_address):
        super().__init__()
        self.blockchain = blockchain
        self.miner_address = miner_address

    def run(self):
        def callback(nonce, hash_val):
            self.log_signal.emit(f"Nonce: {nonce} | Hash: {hash_val}")
            time.sleep(0.001) 

        new_block = self.blockchain.mine_pending_transactions(self.miner_address, callback)
        self.finished_signal.emit(new_block)

class BlockchainApp(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("CryptoChain Ultimate - 密码学全能工作台")
        self.resize(1200, 850)
        self.setStyleSheet(qdarkstyle.load_stylesheet_pyqt5())

        self.blockchain = Blockchain()
        self.wallets = {} 
        self.current_wallet = None 
        self.combo_senders = None
        
        # 算法工具实例
        self.classic_tool = ClassicCipher()
        self.des_tool = DES()
        self.tool_rsa_instance = None # 用于存储工具箱生成的RSA实例
        
        self.is_privacy_mode = False

        # UI 布局
        main_widget = QWidget()
        self.setCentralWidget(main_widget)
        layout = QVBoxLayout(main_widget)

        # 顶部栏
        top_bar = QHBoxLayout()
        header = QLabel("CryptoChain Network")
        header.setStyleSheet("font-size: 24px; font-weight: bold; color: #00FF00;")
        top_bar.addWidget(header)
        top_bar.addStretch()
        
        self.chk_privacy = QCheckBox("隐私模式 (Caesar Log)")
        self.chk_privacy.stateChanged.connect(self.toggle_privacy)
        top_bar.addWidget(self.chk_privacy)
        layout.addLayout(top_bar)

        self.tabs = QTabWidget()
        layout.addWidget(self.tabs)

        self.init_wallet_tab()   
        self.init_transact_tab() 
        self.init_mine_tab()     
        self.init_chain_tab() 
        self.init_algo_tab() # Tab 5 算法工具箱   

    def log(self, text_edit, message):
        if self.is_privacy_mode:
            display_msg = self.classic_tool.caesar_encrypt(message, 3)
            text_edit.append(f"[SEC] {display_msg}")
        else:
            text_edit.append(message)
            
    def toggle_privacy(self, state):
        self.is_privacy_mode = (state == Qt.Checked)
        QMessageBox.information(self, "模式切换", "隐私模式已" + ("开启" if self.is_privacy_mode else "关闭"))

    # === Tab 1: 钱包 (DES) ===
    def init_wallet_tab(self):
        tab = QWidget()
        layout = QHBoxLayout(tab)
        
        left_box = QGroupBox("账户管理")
        left_layout = QFormLayout(left_box)
        
        self.btn_create_wallet = QPushButton("创建新钱包 (RSA)")
        self.btn_create_wallet.clicked.connect(self.create_wallet)
        left_layout.addRow(self.btn_create_wallet)
        
        hbox_des = QHBoxLayout()
        btn_export = QPushButton("DES 导出")
        btn_export.clicked.connect(self.export_wallet_des)
        btn_import = QPushButton("DES 导入")
        btn_import.clicked.connect(self.import_wallet_des)
        hbox_des.addWidget(btn_export)
        hbox_des.addWidget(btn_import)
        left_layout.addRow(hbox_des)
        
        self.wallet_list = QTextEdit()
        self.wallet_list.setReadOnly(True)
        left_layout.addRow("账户列表:", self.wallet_list)
        
        layout.addWidget(left_box, 1)
        
        right_box = QGroupBox("钱包参数")
        right_layout = QVBoxLayout(right_box)
        self.txt_addr = self.add_detail_field(right_layout, "Address:")
        self.txt_pub = self.add_detail_field(right_layout, "Public Key:")
        self.txt_priv = self.add_detail_field(right_layout, "Private Key:")
        layout.addWidget(right_box, 2)
        
        self.tabs.addTab(tab, "1. 钱包(DES)")

    def add_detail_field(self, layout, label):
        layout.addWidget(QLabel(label, styleSheet="color: #4CB7FF"))
        txt = QTextEdit()
        txt.setMaximumHeight(60)
        txt.setReadOnly(True)
        layout.addWidget(txt)
        return txt

    def create_wallet(self):
        w = Wallet()
        name = f"User_{len(self.wallets) + 1}"
        self.register_wallet(name, w)
        QMessageBox.information(self, "成功", f"钱包 {name} 创建成功！")

    def register_wallet(self, name, w):
        self.wallets[name] = w
        self.wallet_list.append(f"{name} -> {w.address[:10]}...")
        if self.combo_senders is not None:
            self.combo_senders.addItem(name)
            self.combo_senders.setCurrentIndex(self.combo_senders.count() - 1)
        self.txt_addr.setText(w.address)
        self.txt_pub.setText(f"E={w.rsa.e}\nN={hex(w.rsa.n)[:50]}...")
        self.txt_priv.setText(f"D={hex(w.rsa.d)[:50]}...\nN={hex(w.rsa.n)[:50]}...")

    def export_wallet_des(self):
        if not self.wallets: return
        name, ok = QInputDialog.getItem(self, "导出钱包", "选择要导出的钱包:", list(self.wallets.keys()), 0, False)
        if ok and name:
            pwd, ok2 = QInputDialog.getText(self, "DES加密", "设置保险箱密码 (用于DES加密):", QLineEdit.Password)
            if ok2 and pwd:
                path, _ = QFileDialog.getSaveFileName(self, "保存钱包文件", name + ".dat")
                if path:
                    w = self.wallets[name]
                    if w.export_to_file(path, pwd):
                        QMessageBox.information(self, "成功", "钱包已用 DES 加密并保存！")

    def import_wallet_des(self):
        path, _ = QFileDialog.getOpenFileName(self, "选择钱包文件")
        if path:
            pwd, ok = QInputDialog.getText(self, "DES解密", "输入保险箱密码:", QLineEdit.Password)
            if ok and pwd:
                w = Wallet.import_from_file(path, pwd)
                if w:
                    name = f"Imported_{len(self.wallets)+1}"
                    self.register_wallet(name, w)
                    QMessageBox.information(self, "成功", "钱包解密成功，已导入系统！")
                else:
                    QMessageBox.warning(self, "失败", "解密失败，密码错误或文件损坏！")

    # === Tab 2: 交易 (AES) ===
    def init_transact_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        
        form_group = QGroupBox("发起交易")
        form = QFormLayout(form_group)
        
        self.combo_senders = QComboBox()
        self.combo_senders.addItem("--- 请先创建钱包 ---")
        self.combo_senders.currentIndexChanged.connect(self.on_sender_changed)
        
        self.input_recp = QLineEdit()
        self.input_recp.setPlaceholderText("接收方地址")
        self.input_amt = QLineEdit()
        self.input_amt.setPlaceholderText("金额")
        
        self.input_memo = QLineEdit()
        self.input_memo.setPlaceholderText("备注信息 (可选)")
        self.input_aes_key = QLineEdit()
        self.input_aes_key.setPlaceholderText("AES 密钥 (若填则加密备注)")
        
        form.addRow("发送方:", self.combo_senders)
        form.addRow("接收方:", self.input_recp)
        form.addRow("金额:", self.input_amt)
        form.addRow("备注信息:", self.input_memo)
        form.addRow("AES加密密钥:", self.input_aes_key)
        
        self.btn_send = QPushButton("RSA签名并广播")
        self.btn_send.clicked.connect(self.sign_and_send)
        self.btn_send.setStyleSheet("background-color: #006600; color: white;")
        form.addRow(self.btn_send)
        
        layout.addWidget(form_group)
        
        self.tx_log = QTextEdit()
        self.tx_log.setStyleSheet("background-color: black; color: #00FF00; font-family: Consolas;")
        layout.addWidget(self.tx_log)
        
        self.tabs.addTab(tab, "2. 交易(AES)")

    def on_sender_changed(self):
        name = self.combo_senders.currentText()
        if name in self.wallets:
            self.current_wallet = self.wallets[name]

    def sign_and_send(self):
        if not self.current_wallet: return
        recp = self.input_recp.text()
        amt = self.input_amt.text()
        memo = self.input_memo.text()
        aes_key = self.input_aes_key.text()
        
        final_memo = memo
        if memo and aes_key:
            try:
                key_bytes = aes_key.encode().ljust(16, b'\0')[:16]
                aes = AES_Tool(key_bytes)
                enc_bytes = aes.encrypt(memo.encode())
                final_memo = "[AES] " + enc_bytes.hex()
                self.log(self.tx_log, f"[-] 备注已用 AES 加密: {final_memo}")
            except Exception as e:
                QMessageBox.warning(self, "AES Error", str(e))
                return

        tx = Transaction(self.current_wallet, recp, amt, final_memo)
        self.log(self.tx_log, f"[-] 构造交易: {tx.to_string()}")
        
        tx.sign_transaction(self.current_wallet)
        self.log(self.tx_log, f"[*] RSA签名完成")
        
        success, msg = self.blockchain.add_transaction(tx)
        if success:
            self.log(self.tx_log, "[+] 广播成功")
            self.update_mempool_ui()
            QMessageBox.information(self, "成功", "交易已广播")
        else:
            QMessageBox.warning(self, "失败", msg)

    # === Tab 3: 挖矿 (不变) ===
    def init_mine_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        
        self.table_pool = QTableWidget()
        self.table_pool.setColumnCount(4) 
        self.table_pool.setHorizontalHeaderLabels(["发送方", "接收方", "金额", "备注"])
        self.table_pool.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        layout.addWidget(QLabel("Mempool"))
        layout.addWidget(self.table_pool)
        
        btn_mine = QPushButton("开始挖矿 (PoW)")
        btn_mine.clicked.connect(self.start_mining)
        layout.addWidget(btn_mine)
        
        self.mine_log = QTextEdit()
        self.mine_log.setStyleSheet("background-color: black; color: #00FF00; font-family: Consolas;")
        layout.addWidget(self.mine_log)
        
        self.tabs.addTab(tab, "3. 挖矿")

    def update_mempool_ui(self):
        self.table_pool.setRowCount(0)
        for tx in self.blockchain.pending_transactions:
            row = self.table_pool.rowCount()
            self.table_pool.insertRow(row)
            self.table_pool.setItem(row, 0, QTableWidgetItem(tx.sender[:8]))
            self.table_pool.setItem(row, 1, QTableWidgetItem(tx.recipient[:8]))
            self.table_pool.setItem(row, 2, QTableWidgetItem(str(tx.amount)))
            self.table_pool.setItem(row, 3, QTableWidgetItem(tx.memo))

    def start_mining(self):
        if not self.blockchain.pending_transactions: return
        self.mine_log.clear()
        
        miner_addr = self.current_wallet.address if self.current_wallet else "System"
        self.thread = MiningThread(self.blockchain, miner_addr)
        self.thread.log_signal.connect(lambda t: self.mine_log.append(t)) 
        self.thread.finished_signal.connect(self.on_mine_finished)
        self.thread.start()

    def on_mine_finished(self, new_block):
        self.mine_log.append(f"\n[SUCCESS] Hash: {new_block.hash}")
        self.update_mempool_ui()
        self.update_chain_ui()

    # === Tab 4: 浏览器 (AES/Hack) ===
    def init_chain_tab(self):
        tab = QWidget()
        layout = QHBoxLayout(tab)
        
        self.chain_list = QTableWidget()
        self.chain_list.setColumnCount(2)
        self.chain_list.setHorizontalHeaderLabels(["高度", "Hash"])
        self.chain_list.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.chain_list.cellClicked.connect(self.show_block_detail)
        layout.addWidget(self.chain_list, 1)
        
        right_layout = QVBoxLayout()
        self.block_detail = QTextEdit()
        right_layout.addWidget(self.block_detail)
        
        aes_box = QGroupBox("AES 备注解密")
        aes_layout = QHBoxLayout(aes_box)
        self.input_dec_key = QLineEdit()
        self.input_dec_key.setPlaceholderText("输入 AES 密钥")
        btn_dec = QPushButton("解密备注")
        btn_dec.clicked.connect(self.try_decrypt_memo)
        aes_layout.addWidget(self.input_dec_key)
        aes_layout.addWidget(btn_dec)
        right_layout.addWidget(aes_box)
        
        btn_hack = QPushButton("手动篡改 (Hack)")
        btn_hack.clicked.connect(self.manual_tamper)
        btn_hack.setStyleSheet("background-color: #C0392B; color: white;")
        right_layout.addWidget(btn_hack)
        
        btn_verify = QPushButton("校验完整性")
        btn_verify.clicked.connect(self.verify_chain)
        right_layout.addWidget(btn_verify)
        
        layout.addLayout(right_layout, 1)
        self.tabs.addTab(tab, "4. 浏览器")
        self.update_chain_ui()

    def update_chain_ui(self):
        self.chain_list.setRowCount(0)
        for block in self.blockchain.chain:
            row = self.chain_list.rowCount()
            self.chain_list.insertRow(row)
            self.chain_list.setItem(row, 0, QTableWidgetItem(str(block.index)))
            self.chain_list.setItem(row, 1, QTableWidgetItem(block.hash))

    def show_block_detail(self, row, col):
        block = self.blockchain.chain[row]
        txt = f"Hash: {block.hash}\nTime: {block.timestamp}\nTransactions:\n"
        for tx in block.transactions:
            txt += f"From: {tx.sender[:6]}.. To: {tx.recipient[:6]}.. Amt: {tx.amount}\n"
            txt += f"Memo: {tx.memo}\n"
        self.block_detail.setText(txt)

    def try_decrypt_memo(self):
        content = self.block_detail.toPlainText()
        if "[AES]" not in content:
            QMessageBox.information(self, "提示", "当前区块没有加密备注")
            return
        key = self.input_dec_key.text()
        if not key: return
        try:
            start = content.find("[AES] ") + 6
            hex_str = content[start:].split()[0] 
            key_bytes = key.encode().ljust(16, b'\0')[:16]
            aes = AES_Tool(key_bytes)
            dec_bytes = aes.decrypt(bytes.fromhex(hex_str))
            plain = dec_bytes.decode()
            QMessageBox.information(self, "解密成功", f"备注原文是：\n{plain}")
        except Exception as e:
            QMessageBox.warning(self, "失败", f"解密失败: {e}")

    def manual_tamper(self):
        row = self.chain_list.currentRow()
        if row < 0 or not self.blockchain.chain[row].transactions: return
        tx = self.blockchain.chain[row].transactions[0]
        new_val, ok = QInputDialog.getText(self, "Hack", "篡改金额:", text=str(tx.amount))
        if ok:
            tx.amount = new_val
            self.show_block_detail(row, 0)

    def verify_chain(self):
        is_valid, msg = self.blockchain.is_chain_valid()
        if is_valid: QMessageBox.information(self, "Pass", msg)
        else: QMessageBox.critical(self, "Fail", msg)

    # ====================================================
    # === Tab 5: 算法工具箱 (复刻截图界面) ===
    # ====================================================
    def init_algo_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        
        # 1. 顶部：剪贴板操作
        # 对应图中的 "从剪贴板获取" 和 "复制到剪贴板"
        # 布局调整为让这两个按钮分别位于左右两侧，或者上方
        top_clipboard = QHBoxLayout()
        btn_paste = QPushButton("从剪贴板粘贴到输入框")
        btn_paste.clicked.connect(self.paste_to_input)
        
        btn_copy = QPushButton("复制输出结果")
        btn_copy.clicked.connect(self.copy_output)
        
        top_clipboard.addWidget(btn_paste)
        top_clipboard.addStretch()
        top_clipboard.addWidget(btn_copy)
        layout.addLayout(top_layout := top_clipboard)

        # 2. 中间：明文/密文显示区 (左右布局)
        # 左侧：输入 (图中标号1)
        # 右侧：输出 (图中标号2)
        splitter = QSplitter(Qt.Horizontal)
        
        # 左侧容器
        left_widget = QWidget()
        left_v = QVBoxLayout(left_widget)
        left_v.addWidget(QLabel("明/密文输入:"))
        self.txt_tool_input = QTextEdit()
        left_v.addWidget(self.txt_tool_input)
        
        # 底部控制：加密/解密按钮放在输入框下方 (对应图中 5, 6)
        # 图中 5, 6 位于左侧面板底部
        btn_layout_left = QHBoxLayout()
        self.btn_tool_encrypt = QPushButton("加密")
        self.btn_tool_decrypt = QPushButton("解密")
        self.btn_tool_encrypt.clicked.connect(lambda: self.run_tool(True))
        self.btn_tool_decrypt.clicked.connect(lambda: self.run_tool(False))
        # 样式微调
        self.btn_tool_encrypt.setStyleSheet("background-color: #555; height: 30px;")
        self.btn_tool_decrypt.setStyleSheet("background-color: #555; height: 30px;")
        
        btn_layout_left.addWidget(self.btn_tool_encrypt)
        btn_layout_left.addWidget(self.btn_tool_decrypt)
        left_v.addLayout(btn_layout_left)
        
        # 底部：密钥输入 (图中标号3) 和 密码类型 (图中标号4)
        form_layout = QFormLayout()
        self.input_tool_key = QLineEdit()
        self.input_tool_key.setPlaceholderText("在此输入密钥")
        
        self.combo_tool_algo = QComboBox()
        # 严格对应 zonghe.py 中的功能
        self.combo_tool_algo.addItems([
            "AES加密算法", 
            "DES加密算法", 
            "RSA公钥加密算法", 
            "移位密码 (凯撒)", 
            "单表置换密码"
        ])
        self.combo_tool_algo.currentIndexChanged.connect(self.on_algo_change)
        
        form_layout.addRow("密钥:", self.input_tool_key)
        form_layout.addRow("密码类型:", self.combo_tool_algo)
        left_v.addLayout(form_layout)

        # 右侧容器
        right_widget = QWidget()
        right_v = QVBoxLayout(right_widget)
        right_v.addWidget(QLabel("加解密输出:"))
        self.txt_tool_output = QTextEdit()
        self.txt_tool_output.setReadOnly(True)
        right_v.addWidget(self.txt_tool_output)
        
        # 底部控制：重置/清空 (对应图中 重置, 7)
        btn_layout_right = QHBoxLayout()
        btn_reset = QPushButton("重置")
        btn_clear = QPushButton("清空输出框")
        btn_reset.clicked.connect(self.reset_tool)
        btn_clear.clicked.connect(lambda: self.txt_tool_output.clear())
        
        btn_layout_right.addWidget(btn_reset)
        btn_layout_right.addWidget(btn_clear)
        right_v.addLayout(btn_layout_right)
        
        # 占位以对齐左侧高度
        right_v.addStretch() 

        splitter.addWidget(left_widget)
        splitter.addWidget(right_widget)
        layout.addWidget(splitter, 1)
        
        self.tabs.addTab(tab, "5. 算法工具箱")

    def paste_to_input(self):
        clipboard = QApplication.clipboard()
        self.txt_tool_input.setText(clipboard.text())

    def copy_output(self):
        clipboard = QApplication.clipboard()
        clipboard.setText(self.txt_tool_output.toPlainText())
        QMessageBox.information(self, "复制", "已复制到剪贴板")

    def reset_tool(self):
        self.txt_tool_input.clear()
        self.txt_tool_output.clear()
        self.input_tool_key.clear()
        self.combo_tool_algo.setCurrentIndex(0)

    def on_algo_change(self):
        algo = self.combo_tool_algo.currentText()
        # 根据算法调整 UI 提示或禁用状态
        if "单表置换" in algo:
            self.input_tool_key.setEnabled(False)
            self.input_tool_key.setPlaceholderText("无需密钥 (使用内置映射表)")
        elif "RSA" in algo:
            self.input_tool_key.setEnabled(False)
            self.input_tool_key.setPlaceholderText("自动生成随机密钥对")
        elif "AES" in algo:
            self.input_tool_key.setEnabled(True)
            self.input_tool_key.setPlaceholderText("自动补全/截断至16字节")
        elif "DES" in algo:
            self.input_tool_key.setEnabled(True)
            self.input_tool_key.setPlaceholderText("自动截取前8字节")
        else:
            self.input_tool_key.setEnabled(True)
            self.input_tool_key.setPlaceholderText("请输入整数密钥")

    def run_tool(self, is_encrypt):
        text = self.txt_tool_input.toPlainText()
        if not text:
            QMessageBox.warning(self, "提示", "请输入内容")
            return
            
        algo = self.combo_tool_algo.currentText()
        key_str = self.input_tool_key.text()
        
        try:
            result = ""
            
            # 1. AES
            if "AES" in algo:
                # 处理密钥: 补全或截断到16字节
                key_bytes = key_str.encode('utf-8').ljust(16, b'\0')[:16]
                aes = AES_Tool(key_bytes)
                if is_encrypt:
                    enc = aes.encrypt(text.encode('utf-8'))
                    result = enc.hex().upper()
                else:
                    # 解密需Hex
                    cipher_bytes = bytes.fromhex(text.strip())
                    dec = aes.decrypt(cipher_bytes)
                    result = dec.decode('utf-8')

            # 2. DES
            elif "DES" in algo:
                # DES密钥8位
                real_key = key_str if key_str else "12345678"
                if is_encrypt:
                    bits = self.des_tool.process_data(text.encode('utf-8'), real_key, 'encrypt')
                    result = self.des_tool.bit_list_to_hex(bits)
                else:
                    cipher_bytes = bytes.fromhex(text.strip())
                    bits = self.des_tool.process_data(cipher_bytes, real_key, 'decrypt')
                    # Bits -> Bytes
                    dec_bytes = bytearray()
                    for i in range(0, len(bits), 8):
                        val = int("".join(map(str, bits[i:i+8])), 2)
                        dec_bytes.append(val)
                    result = dec_bytes.rstrip(b'\x00').decode('utf-8', errors='ignore')

            # 3. 凯撒密码
            elif "移位" in algo:
                try:
                    k = int(key_str)
                except:
                    k = 3 # 默认
                    
                if is_encrypt:
                    result = self.classic_tool.caesar_encrypt(text, k)
                else:
                    result = self.classic_tool.caesar_decrypt(text, k)

            # 4. 单表置换
            elif "单表" in algo:
                if is_encrypt:
                    result = self.classic_tool.subst_encrypt(text)
                else:
                    result = self.classic_tool.subst_decrypt(text)

            # 5. RSA
            elif "RSA" in algo:
                if is_encrypt:
                    # 加密：生成新密钥演示
                    self.txt_tool_output.append("[System] Generating RSA-1024 Keys...")
                    QApplication.processEvents()
                    self.tool_rsa_instance = RSA(key_length=1024)
                    
                    # 打印密钥信息到输出框
                    info = f"--- RSA Key Info ---\nPublic (E, N):\n{self.tool_rsa_instance.e}\n{hex(self.tool_rsa_instance.n)}\n"
                    info += f"Private (D):\n{hex(self.tool_rsa_instance.d)}\n--------------------\n"
                    self.txt_tool_output.setText(info)
                    
                    # 加密
                    c_int = self.tool_rsa_instance.encrypt(text)
                    result = f"[Ciphertext (Hex Int)]:\n{hex(c_int)}"
                else:
                    # 解密
                    if not self.tool_rsa_instance:
                        QMessageBox.warning(self, "错误", "请先点击加密以生成密钥环境")
                        return
                    # 输入必须是 hex 格式的整数
                    c_int = int(text.strip(), 16)
                    dec_text = self.tool_rsa_instance.decrypt(c_int)
                    result = f"[Decrypted]: {dec_text}"

            self.txt_tool_output.append(f"\n>>> {'加密' if is_encrypt else '解密'}结果:\n{result}")

        except Exception as e:
            QMessageBox.warning(self, "运算错误", f"错误详情:\n{str(e)}")