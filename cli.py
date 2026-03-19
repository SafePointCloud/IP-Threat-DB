"""
命令行交互式查询工具

提供一个简单的命令行界面，用于查询 IP 地址的威胁等级。
"""

from ipdb import IPDB
import ipaddress
import readline  # 提供命令行编辑和历史记录功能


# 威胁等级名称映射
level = [
    'UNKNOWN',           # 0 - 未知/无威胁
    'LIGHT_MALICIOUS',   # 1 - 轻度恶意
    'MEDIUM_MALICIOUS',  # 2 - 中度恶意
    'CRITICAL_MALICIOUS' # 3 - 高度恶意
]


def main():
    """
    主函数：启动交互式查询界面
    
    加载威胁情报数据库，然后循环读取用户输入的 IP 地址并返回威胁等级。
    """
    # 初始化数据库并加载数据
    db = IPDB()
    db.load('./ip-threat.db')

    # 交互式查询循环
    while True:
        # 读取用户输入的 IP 地址
        ip = input('(IPDB) > ')
        
        # 查询并显示威胁等级
        # db.get() 返回威胁等级索引，通过 level 数组转换为名称
        print('%s => %s' % (ip, level[db.get(ip.encode())]))


if __name__ == '__main__':
    main()
