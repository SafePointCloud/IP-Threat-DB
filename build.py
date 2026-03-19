"""
数据库构建脚本

从威胁情报文件中读取 IP 地址列表，构建 IP 威胁数据库。
支持三个威胁等级：轻危、中危、高危。
"""

from ipdb import IPDB
import ipaddress

# 威胁等级常量定义
LIGHT_MALICIOUS    = 1  # 轻度恶意
MEDIUM_MALICIOUS   = 2  # 中度恶意
CRITICAL_MALICIOUS = 3  # 高度恶意


def build():
    """
    构建威胁情报数据库
    
    从三个文本文件中读取 CIDR 网络地址，并将其中的每个 IP 地址
    标记为相应的威胁等级，最后将数据库保存到文件。
    
    输入文件：
        - 50k.txt: 轻度恶意 IP 列表（约 50000 个）
        - 20k.txt: 中度恶意 IP 列表（约 20000 个）
        - 5k.txt: 高度恶意 IP 列表（约 5000 个）
    
    输出文件：
        - ip-threat.db: 二进制数据库文件
    """
    db = IPDB()

    # 处理轻度恶意 IP 列表
    with open('./50k.txt') as f:
        for line in f:
            # 解析 CIDR 网络地址
            network = ipaddress.ip_network(line.strip())
            # 遍历网络中的每个 IP 地址
            for ip in network:
                db.set((str(ip).encode()), LIGHT_MALICIOUS)

    # 处理中度恶意 IP 列表
    with open('./20k.txt') as f:
        for line in f:
            network = ipaddress.ip_network(line.strip())
            for ip in network:
                db.set((str(ip).encode()), MEDIUM_MALICIOUS)

    # 处理高度恶意 IP 列表
    with open('./5k.txt') as f:
        for line in f:
            network = ipaddress.ip_network(line.strip())
            for ip in network:
                db.set((str(ip).encode()), CRITICAL_MALICIOUS)

    # 导出数据库到文件
    db.dump('ip-threat.db')


if __name__ == '__main__':
    build()
