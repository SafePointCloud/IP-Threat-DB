"""
数据库性能测试脚本

用于测试 IP 威胁数据库的性能和准确性。
通过随机生成 IP 地址进行查询，统计查询速度和准确率。
"""

from ipdb import IPDB
import ipaddress
import readline
import time
import random

# 威胁等级常量定义
LIGHT_MALICIOUS    = 1  # 轻度恶意
MEDIUM_MALICIOUS   = 2  # 中度恶意
CRITICAL_MALICIOUS = 3  # 高度恶意

# 威胁等级名称映射
level = [
    'UNKNOWN',           # 0 - 未知/无威胁
    'LIGHT_MALICIOUS',   # 1 - 轻度恶意
    'MEDIUM_MALICIOUS',  # 2 - 中度恶意
    'CRITICAL_MALICIOUS' # 3 - 高度恶意
]


def main():
    """
    主测试函数
    
    测试流程：
    1. 将 0.0.0.0/16 网段的所有 IP 标记为高危（共 65536 个地址）
    2. 随机查询属于该网段的 IP，验证是否正确返回高危
    3. 随机查询不属于该网段的 IP，验证是否返回无威胁
    4. 统计总查询次数、耗时和误报率
    """
    db = IPDB()
    black = 0
    
    # 将 0.0.0.0/16 网段标记为高危
    # 这个网段包含 256 * 256 = 65536 个 IP 地址
    for a in range(256):
        for b in range(256):
            db.set(b'0.0.%d.%d' % (a, b), 3)
            black += 1
    
    print('total %d black inserted' % black)
    
    # 开始性能测试
    cnt = 0    # 总查询次数
    fp = 0     # 误报次数（False Positive）
    t = time.time_ns()  # 记录开始时间
    
    # 测试 1：查询应该被标记为高危的 IP（0.0.x.x）
    for i in range(10000):
        v = db.get(b'0.0.%d.%d' % (
            random.randint(0, 255),
            random.randint(0, 255)
        ))
        cnt += 1
        if v != 3:
            # 应该返回 3（高危），但返回了其他值，这是漏报
            fp += 1
    
    # 测试 2：查询应该未被标记的 IP（随机 IP，排除 0.0.x.x）
    for i in range(10000):
        v = db.get(b'%d.%d.%d.%d' % (
            random.randint(1, 255),   # 第一段从 1 开始，避开 0.0.x.x
            random.randint(0, 255),
            random.randint(0, 255),
            random.randint(0, 255)
        ))
        cnt += 1
        if v != 0:
            # 应该返回 0（无威胁），但返回了其他值，这是误报
            fp += 1
    
    # 计算并输出测试结果
    elapsed_ms = (time.time_ns() - t) // 10 ** 6
    accuracy = (1 - fp / cnt) * 100
    print('run %d times in %d ms, %d fp found, accuracy is %.2f%%' % (cnt, elapsed_ms, fp, accuracy))
        

if __name__ == '__main__':
    main()
