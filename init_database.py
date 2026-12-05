"""
数据库初始化脚本
运行此脚本初始化SQLite数据库
"""
import os
import sys

# 添加项目路径
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from utils.database import DatabaseManager
import config

def init_db():
    """初始化数据库"""
    print("正在初始化数据库...")
    
    # 确保目录存在
    os.makedirs(os.path.dirname(config.DATABASE_PATH), exist_ok=True)
    
    # 创建数据库管理器（会自动创建表）
    db = DatabaseManager(config.DATABASE_PATH)
    
    print(f"数据库已创建: {config.DATABASE_PATH}")
    print("数据库表:")
    print("  - traffic_records (流量记录)")
    print("  - custom_rules (自定义规则)")
    print("  - defense_recommendations (防御建议)")
    print("  - model_training_logs (训练日志)")
    print("\n初始化完成！")

if __name__ == '__main__':
    init_db()
