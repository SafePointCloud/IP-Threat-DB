"""
IP 数据库模块

实现了一个基于布隆过滤器的 IP 地址威胁等级数据库。
使用 MD5 哈希和多个哈希表来存储和查询 IP 地址的威胁等级。
"""

import hashlib

# 数据库大小：256^3，覆盖 IPv4 地址空间的前三个字节
SIZE = 256 * 256 * 256


class IPDB:
    """
    IP 地址威胁等级数据库
    
    使用布隆过滤器原理，通过 5 个独立的哈希表来存储 IP 地址的威胁等级。
    每个地址的威胁等级占用 2 bit，可以表示 0-3 四个等级。
    """
    
    def __init__(self):
        """
        初始化数据库
        
        创建一个字节数组来存储所有数据。
        每个表的大小为 SIZE / 4 字节（因为每 4 个地址共享 1 字节）。
        共有 5 个表，所以总大小为 SIZE / 4 * 5 字节。
        """
        self.data = bytearray(SIZE // 4 * 5)

    def ipToKey(self, ip):
        """
        将 IP 地址转换为 5 个哈希键
        
        对 IP 地址进行 1000 次 MD5 哈希迭代，然后从结果中提取 5 个 3 字节的整数作为键。
        这种多重哈希增加了碰撞的难度，提高了数据准确性。
        
        Args:
            ip: 字节串形式的 IP 地址，如 b'192.168.1.1'
        
        Returns:
            list: 包含 5 个整数的列表，每个整数是一个哈希表的键
        """
        # 初始 MD5 哈希
        md5 = hashlib.md5(ip).digest()
        
        # 进行 1000 次哈希迭代，增加安全性
        for i in range(1000):
            md5 = hashlib.md5(md5).digest()
        
        keys = []
        # 从 15 字节的 MD5 结果中提取 5 个 3 字节的整数
        for i in range(5):
            key = 0
            key += md5[i * 3 + 0] * 256 ** 0  # 最低字节
            key += md5[i * 3 + 1] * 256 ** 1  # 中间字节
            key += md5[i * 3 + 2] * 256 ** 2  # 最高字节
            keys.append(key)
        return keys

    def setMap(self, table, key, flag):
        """
        在指定的哈希表中设置键对应的威胁等级
        
        使用位操作来存储 2 bit 的威胁等级。
        每个字节存储 4 个地址的威胁等级，通过 key % 4 确定位置。
        
        Args:
            table: 哈希表索引（0-4）
            key: 哈希键
            flag: 威胁等级（0-3）
        """
        # 计算字节偏移量
        offset = table * SIZE // 4 + key // 4
        
        # 读取当前字节值
        v = self.data[offset]
        
        # 清除目标位置的 2 bit（设置为 0）
        # 掩码数组用于清除不同位置的 bit
        v &= [0b11111100, 0b11110011, 0b11001111, 0b00111111][key % 4]
        
        # 设置目标位置的 2 bit 为新的威胁等级
        v |= flag << (key % 4) * 2
        
        # 写回数据
        self.data[offset] = v

    def set(self, ip, flag):
        """
        设置 IP 地址的威胁等级
        
        将 IP 地址映射到 5 个哈希表的键，然后在每个表中设置相同的威胁等级。
        这种多重设置确保了查询时的准确性。
        
        Args:
            ip: 字节串形式的 IP 地址
            flag: 威胁等级（0-3）
        """
        keys = self.ipToKey(ip)
        for i in range(len(keys)):
            self.setMap(i, keys[i], flag)

    def dump(self, path):
        """
        将数据库导出到文件
        
        Args:
            path: 输出文件路径
        """
        with open(path, 'wb') as f:
            f.write(self.data)

    def getMap(self, table, key):
        """
        从指定的哈希表中获取键对应的威胁等级
        
        读取存储的字节，然后提取相应位置的 2 bit 威胁等级。
        
        Args:
            table: 哈希表索引（0-4）
            key: 哈希键
        
        Returns:
            int: 威胁等级（0-3）
        """
        # 计算字节偏移量
        offset = table * SIZE // 4 + key // 4
        
        # 读取当前字节值
        v = self.data[offset]
        
        # 提取目标位置的 2 bit
        # 掩码数组用于提取不同位置的 bit
        v &= [0b00000011, 0b00001100, 0b00110000, 0b11000000][key % 4]
        
        # 右移到最低 2 bit
        v >>= key % 4 * 2
        
        return v

    def get(self, ip):
        """
        查询 IP 地址的威胁等级
        
        将 IP 地址映射到 5 个哈希表的键，然后检查所有表中的值是否一致。
        如果所有表返回相同的值，则返回该值；否则返回 0（表示未知/无威胁）。
        这种设计可以检测并过滤掉大部分哈希碰撞导致的误报。
        
        Args:
            ip: 字节串形式的 IP 地址
        
        Returns:
            int: 威胁等级（0-3），如果数据不一致则返回 0
        """
        keys = self.ipToKey(ip)
        value = -1  # 初始化为 -1，表示尚未设置
        
        for i in range(len(keys)):
            v = self.getMap(i, keys[i])
            if value == -1:
                # 第一个值，记录下来
                value = v
            elif value != v:
                # 值不一致，说明存在碰撞或数据被覆盖，返回 0
                return 0
        
        return value

    def load(self, path):
        """
        从文件加载数据库
        
        Args:
            path: 数据库文件路径
        """
        with open(path, 'rb') as f:
            self.data = bytearray(f.read())
