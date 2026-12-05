"""
数据库模块 - SQLite数据库操作
"""
import sqlite3
import json
import os
from datetime import datetime
import config


class DatabaseManager:
    """数据库管理器"""
    
    def __init__(self, db_path=None):
        if db_path is None:
            db_path = config.DATABASE_PATH
        
        # 确保目录存在
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        
        self.db_path = db_path
        self.init_database()
    
    def get_connection(self):
        """获取数据库连接"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn
    
    def init_database(self):
        """初始化数据库表"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        # 流量记录表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS traffic_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                src_ip TEXT,
                dst_ip TEXT,
                src_port INTEGER,
                dst_port INTEGER,
                protocol TEXT,
                packet_length INTEGER,
                packet_count INTEGER,
                duration REAL,
                bytes_per_second REAL,
                predicted_label INTEGER,
                predicted_type TEXT,
                risk_level TEXT,
                confidence REAL,
                timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
                source_file TEXT
            )
        ''')
        
        # 自定义规则表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS custom_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_type TEXT NOT NULL,
                rule_name TEXT,
                rule_config TEXT NOT NULL,
                priority INTEGER DEFAULT 0,
                enabled INTEGER DEFAULT 1,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                description TEXT
            )
        ''')
        
        # 防御建议表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS defense_recommendations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                attack_type TEXT NOT NULL,
                immediate_actions TEXT,
                long_term_actions TEXT,
                updated_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        # 模型训练记录表
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS model_training_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                model_name TEXT,
                algorithm TEXT,
                accuracy REAL,
                precision REAL,
                recall REAL,
                f1_score REAL,
                training_time TEXT DEFAULT CURRENT_TIMESTAMP,
                dataset_info TEXT
            )
        ''')
        
        # 初始化防御建议
        self._init_defense_recommendations(cursor)
        
        conn.commit()
        conn.close()
    
    def _init_defense_recommendations(self, cursor):
        """初始化防御建议数据"""
        for attack_type, recommendations in config.DEFENSE_RECOMMENDATIONS.items():
            cursor.execute('''
                INSERT OR IGNORE INTO defense_recommendations 
                (attack_type, immediate_actions, long_term_actions)
                VALUES (?, ?, ?)
            ''', (
                attack_type,
                json.dumps(recommendations.get('immediate', []), ensure_ascii=False),
                json.dumps(recommendations.get('long_term', []), ensure_ascii=False)
            ))
    
    # ========== 流量记录操作 ==========
    
    def save_traffic_records(self, records):
        """保存流量记录"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        for record in records:
            cursor.execute('''
                INSERT INTO traffic_records 
                (src_ip, dst_ip, src_port, dst_port, protocol, packet_length,
                 packet_count, duration, bytes_per_second, predicted_label,
                 predicted_type, risk_level, confidence, source_file)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                record.get('src_ip'),
                record.get('dst_ip'),
                record.get('src_port'),
                record.get('dst_port'),
                record.get('protocol'),
                record.get('packet_length'),
                record.get('packet_count'),
                record.get('duration'),
                record.get('bytes_per_second'),
                record.get('predicted_label'),
                record.get('predicted_type'),
                record.get('risk_level'),
                record.get('confidence'),
                record.get('source_file')
            ))
        
        conn.commit()
        conn.close()
        return len(records)
    
    def get_traffic_records(self, limit=1000, offset=0, attack_type=None):
        """获取流量记录"""
        conn = self.get_connection()
        
        query = 'SELECT * FROM traffic_records'
        params = []
        
        if attack_type:
            query += ' WHERE predicted_type = ?'
            params.append(attack_type)
        
        query += ' ORDER BY timestamp DESC LIMIT ? OFFSET ?'
        params.extend([limit, offset])
        
        cursor = conn.execute(query, params)
        records = [dict(row) for row in cursor.fetchall()]
        conn.close()
        
        return records
    
    def get_traffic_stats(self):
        """获取流量统计信息"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        # 总体统计
        cursor.execute('''
            SELECT 
                COUNT(*) as total,
                SUM(CASE WHEN predicted_label = 0 THEN 1 ELSE 0 END) as normal_count,
                SUM(CASE WHEN predicted_label > 0 THEN 1 ELSE 0 END) as attack_count
            FROM traffic_records
        ''')
        overall = dict(cursor.fetchone())
        
        # 按攻击类型统计
        cursor.execute('''
            SELECT predicted_type, COUNT(*) as count
            FROM traffic_records
            GROUP BY predicted_type
            ORDER BY count DESC
        ''')
        by_type = [dict(row) for row in cursor.fetchall()]
        
        # 按协议统计
        cursor.execute('''
            SELECT protocol, COUNT(*) as count
            FROM traffic_records
            GROUP BY protocol
            ORDER BY count DESC
        ''')
        by_protocol = [dict(row) for row in cursor.fetchall()]
        
        # 按风险等级统计
        cursor.execute('''
            SELECT risk_level, COUNT(*) as count
            FROM traffic_records
            GROUP BY risk_level
        ''')
        by_risk = [dict(row) for row in cursor.fetchall()]
        
        # Top源IP
        cursor.execute('''
            SELECT src_ip, COUNT(*) as count
            FROM traffic_records
            GROUP BY src_ip
            ORDER BY count DESC
            LIMIT 10
        ''')
        top_src_ip = [dict(row) for row in cursor.fetchall()]
        
        # Top目的端口
        cursor.execute('''
            SELECT dst_port, COUNT(*) as count
            FROM traffic_records
            GROUP BY dst_port
            ORDER BY count DESC
            LIMIT 10
        ''')
        top_dst_port = [dict(row) for row in cursor.fetchall()]
        
        conn.close()
        
        return {
            'overall': overall,
            'by_type': by_type,
            'by_protocol': by_protocol,
            'by_risk': by_risk,
            'top_src_ip': top_src_ip,
            'top_dst_port': top_dst_port
        }
    
    def clear_traffic_records(self):
        """清空流量记录"""
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute('DELETE FROM traffic_records')
        conn.commit()
        conn.close()
    
    # ========== 规则操作 ==========
    
    def save_rule(self, rule_type, rule_config, rule_name=None, priority=0, description=None):
        """保存规则"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT INTO custom_rules (rule_type, rule_name, rule_config, priority, description)
            VALUES (?, ?, ?, ?, ?)
        ''', (rule_type, rule_name, json.dumps(rule_config, ensure_ascii=False), priority, description))
        
        rule_id = cursor.lastrowid
        conn.commit()
        conn.close()
        
        return rule_id
    
    def get_rules(self, enabled_only=True):
        """获取规则列表"""
        conn = self.get_connection()
        
        query = 'SELECT * FROM custom_rules'
        if enabled_only:
            query += ' WHERE enabled = 1'
        query += ' ORDER BY priority DESC, id DESC'
        
        cursor = conn.execute(query)
        rules = [dict(row) for row in cursor.fetchall()]
        
        # 解析 rule_config JSON
        for rule in rules:
            if rule.get('rule_config'):
                rule['rule_config'] = json.loads(rule['rule_config'])
        
        conn.close()
        return rules
    
    def update_rule(self, rule_id, **kwargs):
        """更新规则"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        update_fields = []
        params = []
        
        for key, value in kwargs.items():
            if key == 'rule_config':
                value = json.dumps(value, ensure_ascii=False)
            update_fields.append(f'{key} = ?')
            params.append(value)
        
        params.append(rule_id)
        
        cursor.execute(
            f'UPDATE custom_rules SET {", ".join(update_fields)} WHERE id = ?',
            params
        )
        
        conn.commit()
        conn.close()
        
        return cursor.rowcount > 0
    
    def delete_rule(self, rule_id):
        """删除规则"""
        conn = self.get_connection()
        cursor = conn.cursor()
        cursor.execute('DELETE FROM custom_rules WHERE id = ?', (rule_id,))
        conn.commit()
        conn.close()
        return cursor.rowcount > 0
    
    def test_rule(self, rule, traffic_record):
        """测试规则"""
        rule_type = rule['rule_type']
        rule_config = rule['rule_config']
        
        if rule_type == 'ip_blacklist':
            return traffic_record.get('src_ip') in rule_config.get('ips', [])
        
        elif rule_type == 'ip_whitelist':
            if rule_config.get('ips'):
                return traffic_record.get('src_ip') not in rule_config['ips']
            return False
        
        elif rule_type == 'port_block':
            return traffic_record.get('dst_port') in rule_config.get('ports', [])
        
        elif rule_type == 'protocol_block':
            return traffic_record.get('protocol') in rule_config.get('protocols', [])
        
        elif rule_type == 'rate_limit':
            packets_per_second = traffic_record.get('packet_count', 0) / max(traffic_record.get('duration', 1), 0.001)
            return packets_per_second > rule_config.get('threshold', 100)
        
        return False
    
    def export_rules(self):
        """导出所有规则"""
        rules = self.get_rules(enabled_only=False)
        return json.dumps(rules, ensure_ascii=False, indent=2)
    
    def import_rules(self, rules_json):
        """导入规则"""
        data = json.loads(rules_json)
        
        # 支持两种格式: {"rules": [...]} 或直接数组 [...]
        if isinstance(data, dict) and 'rules' in data:
            rules = data['rules']
        elif isinstance(data, list):
            rules = data
        else:
            raise ValueError("不支持的JSON格式")
        
        count = 0
        for rule in rules:
            if isinstance(rule, dict):
                self.save_rule(
                    rule_type=rule.get('rule_type', rule.get('type', '')),
                    rule_config=rule.get('rule_config', rule.get('config', {})),
                    rule_name=rule.get('rule_name', rule.get('name')),
                    priority=rule.get('priority', 0),
                    description=rule.get('description', '')
                )
                count += 1
        
        return count
    
    # ========== 防御建议操作 ==========
    
    def get_defense_recommendations(self, attack_type):
        """获取防御建议"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT * FROM defense_recommendations WHERE attack_type = ?
        ''', (attack_type,))
        
        row = cursor.fetchone()
        conn.close()
        
        if row:
            return {
                'attack_type': row['attack_type'],
                'immediate': json.loads(row['immediate_actions']),
                'long_term': json.loads(row['long_term_actions'])
            }
        return None
    
    def get_all_defense_recommendations(self):
        """获取所有防御建议"""
        conn = self.get_connection()
        cursor = conn.execute('SELECT * FROM defense_recommendations')
        
        recommendations = []
        for row in cursor.fetchall():
            recommendations.append({
                'attack_type': row['attack_type'],
                'immediate': json.loads(row['immediate_actions']),
                'long_term': json.loads(row['long_term_actions'])
            })
        
        conn.close()
        return recommendations
    
    # ========== 模型训练日志 ==========
    
    def save_training_log(self, model_name, algorithm, metrics, dataset_info=None):
        """保存训练日志"""
        conn = self.get_connection()
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT INTO model_training_logs 
            (model_name, algorithm, accuracy, precision, recall, f1_score, dataset_info)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (
            model_name, algorithm,
            metrics.get('accuracy'), metrics.get('precision'),
            metrics.get('recall'), metrics.get('f1_score'),
            json.dumps(dataset_info, ensure_ascii=False) if dataset_info else None
        ))
        
        log_id = cursor.lastrowid
        conn.commit()
        conn.close()
        
        return log_id
    
    def get_training_logs(self, limit=10):
        """获取训练日志"""
        conn = self.get_connection()
        cursor = conn.execute('''
            SELECT * FROM model_training_logs
            ORDER BY training_time DESC
            LIMIT ?
        ''', (limit,))
        
        logs = [dict(row) for row in cursor.fetchall()]
        conn.close()
        return logs
