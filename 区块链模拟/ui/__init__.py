def __init__(self):
        # ... (前面的代码不变) ...
        self.wallets = {} 
        self.current_wallet = None 
        
        # 【新增】用于在交易界面选择发送方
        self.combo_senders = None 
        
        # ... (UI布局代码) ...