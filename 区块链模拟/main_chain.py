import sys
import os
from PyQt5.QtWidgets import QApplication
from ui.chain_window import BlockchainApp

# 修复路径问题
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = BlockchainApp()
    window.show()
    sys.exit(app.exec_())