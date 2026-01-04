import sys
import time
import json
from PyQt5.QtWidgets import (QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, 
                             QPushButton, QLabel, QTabWidget, QTextEdit, 
                             QLineEdit, QFormLayout, QGroupBox, QProgressBar, 
                             QMessageBox, QSplitter, QTableWidget, QTableWidgetItem,
                             QHeaderView, QComboBox, QInputDialog, QCheckBox, QFileDialog) 
from PyQt5.QtCore import Qt, QThread, pyqtSignal
import qdarkstyle

# 引入所有算法库
from utils.blockchain_core import Wallet, Transaction, Blockchain
from utils.crypto_lib import AES_Tool, ClassicCipher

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
        self.setWindowTitle("CryptoChain Ultimate - 全算法集成版")
        self.resize(1150, 800)
        self.setStyleSheet(qdarkstyle.load_stylesheet_pyqt5())

        self.blockchain = Blockchain()
        self.wallets = {} 
        self.current_wallet = None 
        self.combo_senders = None
        
        # 古典密码工具 (用于混淆日志)
        self.classic_tool = ClassicCipher()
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
        
        # 【新增】隐私模式开关 (用凯撒密码)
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

    # --- 日志混淆辅助函数 ---
    def log(self, text_edit, message):
        """统一的日志输出接口，支持凯撒混淆"""
        if self.is_privacy_mode:
            # 凯撒加密，密钥偏移 3
            display_msg = self.classic_tool.caesar_encrypt(message, 3)
            text_edit.append(f"[SEC] {display_msg}")
        else:
            text_edit.append(message)
            
    def toggle_privacy(self, state):
        self.is_privacy_mode = (state == Qt.Checked)
        QMessageBox.information(self, "模式切换", "隐私模式已" + ("开启" if self.is_privacy_mode else "关闭") + "\n日志将使用凯撒密码(Offset=3)进行混淆/还原。")

    # === Tab 1: 钱包 (DES) ===
    def init_wallet_tab(self):
        tab = QWidget()
        layout = QHBoxLayout(tab)
        
        left_box = QGroupBox("账户管理")
        left_layout = QFormLayout(left_box)
        
        self.btn_create_wallet = QPushButton("创建新钱包 (RSA)")
        self.btn_create_wallet.clicked.connect(self.create_wallet)
        left_layout.addRow(self.btn_create_wallet)
        
        # 【新增】DES 导入导出按钮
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
        # 更新显示
        self.txt_addr.setText(w.address)
        self.txt_pub.setText(f"E={w.rsa.e}\nN={hex(w.rsa.n)[:50]}...")
        self.txt_priv.setText(f"D={hex(w.rsa.d)[:50]}...\nN={hex(w.rsa.n)[:50]}...")

    # 【新增】DES 导出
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

    # 【新增】DES 导入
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
        
        # 【新增】AES 备注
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
        
        # 【新增】AES 加密逻辑
        final_memo = memo
        if memo and aes_key:
            try:
                # 补全16位key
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
        self.table_pool.setColumnCount(4) # 增加 Memo 列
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
        self.thread.log_signal.connect(lambda t: self.mine_log.append(t)) # 这里的Log太快不建议混淆
        self.thread.finished_signal.connect(self.on_mine_finished)
        self.thread.start()

    def on_mine_finished(self, new_block):
        self.mine_log.append(f"\n[SUCCESS] Hash: {new_block.hash}")
        self.update_mempool_ui()
        self.update_chain_ui()

    # === Tab 4: 浏览器 (增加 AES 解密) ===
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
        
        # 【新增】AES 解密工具
        aes_box = QGroupBox("AES 备注解密")
        aes_layout = QHBoxLayout(aes_box)
        self.input_dec_key = QLineEdit()
        self.input_dec_key.setPlaceholderText("输入 AES 密钥")
        btn_dec = QPushButton("解密备注")
        btn_dec.clicked.connect(self.try_decrypt_memo)
        aes_layout.addWidget(self.input_dec_key)
        aes_layout.addWidget(btn_dec)
        right_layout.addWidget(aes_box)
        
        # 篡改按钮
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
        """尝试解密浏览器中显示的 AES 备注"""
        content = self.block_detail.toPlainText()
        if "[AES]" not in content:
            QMessageBox.information(self, "提示", "当前区块没有加密备注")
            return
            
        key = self.input_dec_key.text()
        if not key: return
        
        try:
            # 简单粗暴提取：假设只有一条 memo
            start = content.find("[AES] ") + 6
            hex_str = content[start:].split()[0] # 获取 hex
            
            key_bytes = key.encode().ljust(16, b'\0')[:16]
            aes = AES_Tool(key_bytes)
            
            dec_bytes = aes.decrypt(bytes.fromhex(hex_str))
            plain = dec_bytes.decode()
            
            QMessageBox.information(self, "解密成功", f"备注原文是：\n{plain}")
        except Exception as e:
            QMessageBox.warning(self, "失败", f"解密失败 (密钥错误?)\n{e}")

    def manual_tamper(self):
        # ... (和之前一样的篡改逻辑，省略以节省篇幅，功能保留) ...
        row = self.chain_list.currentRow()
        if row < 0 or not self.blockchain.chain[row].transactions: return
        tx = self.blockchain.chain[row].transactions[0]
        new_val, ok = QInputDialog.getText(self, "Hack", "篡改金额:", text=str(tx.amount))
        if ok:
            tx.amount = new_val
            self.show_block_detail(row, 0)

    def verify_chain(self):
        is_valid, msg = self.blockchain.is_chain_valid()
        QMessageBox.information(self, "Result", msg)