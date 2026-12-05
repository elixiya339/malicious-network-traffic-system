"""
配置文件 - 系统全局配置
"""
import os

# 项目根目录
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# 模型存储目录
MODELS_DIR = os.path.join(BASE_DIR, 'trained_models')
UPLOADS_DIR = os.path.join(BASE_DIR, 'uploads')
DATA_DIR = os.path.join(BASE_DIR, 'data')

# 数据库路径
DATABASE_PATH = os.path.join(DATA_DIR, 'traffic.db')

# 默认模型路径
DEFAULT_MODEL_PATH = os.path.join(MODELS_DIR, 'traffic_classifier.pkl')

# 允许上传的文件类型
ALLOWED_EXTENSIONS = {'csv'}

# 最大文件大小 (MB)
MAX_FILE_SIZE = 50

# 数据预处理配置
PREPROCESSING_CONFIG = {
    'fill_missing': 'median',  # 缺失值填充方式: mean, median, mode
    'remove_duplicates': True,
    'remove_outliers': True,
    'outlier_threshold': 3,  # Z-score 阈值
    'normalize_method': 'standard'  # standard, minmax
}

# 特征配置
FEATURE_CONFIG = {
    'numerical_features': [
        'packet_length',      # 数据包长度
        'src_port',          # 源端口
        'dst_port',          # 目的端口
        'packet_count',      # 包数量
        'duration',          # 连接时长
        'bytes_per_second',  # 传输速率
    ],
    'categorical_features': [
        'protocol',          # 协议类型
    ],
    'engineered_features': [
        'packet_length_mean',    # 平均包长度
        'packet_length_std',     # 包长度标准差
        'packet_rate',           # 包传输频率
        'bytes_ratio',           # 字节比
    ]
}

# 攻击类型映射
ATTACK_TYPES = {
    0: {'name': '正常流量', 'category': 'normal', 'risk_level': '低', 'description': '正常网络通信'},
    1: {'name': 'DDoS攻击', 'category': 'attack', 'risk_level': '高', 'description': '分布式拒绝服务攻击'},
    2: {'name': '端口扫描', 'category': 'attack', 'risk_level': '中', 'description': '端口扫描探测'},
    3: {'name': '暴力破解', 'category': 'attack', 'risk_level': '高', 'description': '暴力登录尝试'},
    4: {'name': 'SQL注入', 'category': 'attack', 'risk_level': '高', 'description': 'SQL注入攻击'},
    5: {'name': '爬虫', 'category': 'attack', 'risk_level': '低', 'description': '网络爬虫行为'},
    6: {'name': 'XSS攻击', 'category': 'attack', 'risk_level': '中', 'description': '跨站脚本攻击'},
    7: {'name': '恶意软件', 'category': 'attack', 'risk_level': '高', 'description': '恶意软件通信'}
}

# 模型配置
MODEL_CONFIG = {
    'algorithms': {
        'random_forest': {
            'n_estimators': 100,
            'max_depth': 10,
            'random_state': 42
        },
        'svm': {
            'C': 1.0,
            'kernel': 'rbf',
            'gamma': 'scale'
        },
        'decision_tree': {
            'max_depth': 10,
            'random_state': 42
        }
    },
    'cv_folds': 5,  # 5折交叉验证
    'grid_search': True,
    'test_size': 0.2
}

# 防御建议库
DEFENSE_RECOMMENDATIONS = {
    'DDoS攻击': {
        'immediate': [
            '启用流量限制，限制单IP连接数',
            '开启CDN服务分散流量',
            '启用DDoS防护服务',
            '临时屏蔽异常IP'
        ],
        'long_term': [
            '配置Web应用防火墙(WAF)',
            '部署流量清洗设备',
            '建立弹性伸缩机制',
            '定期进行DDoS演练'
        ]
    },
    '端口扫描': {
        'immediate': [
            '屏蔽频繁扫描的IP地址',
            '关闭不必要的端口',
            '启用防火墙日志记录'
        ],
        'long_term': [
            '最小化暴露的服务端口',
            '部署入侵检测系统(IDS)',
            '定期进行端口审计',
            '使用端口敲门技术保护SSH'
        ]
    },
    '暴力破解': {
        'immediate': [
            '临时锁定可疑账户',
            '增加登录失败次数限制',
            '启用账户锁定策略'
        ],
        'long_term': [
            '强制实施强密码策略',
            '启用双因素认证(2FA)',
            '限制登录IP范围',
            '部署登录失败通知机制'
        ]
    },
    'SQL注入': {
        'immediate': [
            '检查并清理输入参数',
            '临时关闭受影响功能',
            '审查最近修改的代码'
        ],
        'long_term': [
            '使用参数化查询',
            '实施输入验证和白名单',
            '部署WAF防护规则',
            '定期进行代码安全审计'
        ]
    },
    '爬虫': {
        'immediate': [
            '分析爬虫特征并屏蔽IP',
            '启用robots.txt限制',
            '添加访问频率限制'
        ],
        'long_term': [
            '部署反爬虫机制',
            '使用验证码防护',
            '监控异常访问模式',
            '实施API访问限流'
        ]
    },
    'XSS攻击': {
        'immediate': [
            '转义用户输入内容',
            '清理恶意脚本代码',
            '启用内容安全策略(CSP)'
        ],
        'long_term': [
            '实施输入输出编码',
            '配置严格的内容安全策略',
            '使用HTTPOnly和Secure Cookie',
            '定期进行安全测试'
        ]
    },
    '恶意软件': {
        'immediate': [
            '隔离受感染主机',
            '阻断恶意软件通信',
            '进行全面病毒扫描'
        ],
        'long_term': [
            '部署端点检测响应(EDR)',
            '实施网络分段',
            '定期更新安全补丁',
            '加强用户安全意识培训'
        ]
    }
}

# 规则配置
RULE_TYPES = {
    'ip_whitelist': {'name': 'IP白名单', 'description': '允许特定IP访问'},
    'ip_blacklist': {'name': 'IP黑名单', 'description': '禁止特定IP访问'},
    'port_block': {'name': '端口封禁', 'description': '禁止访问特定端口'},
    'protocol_block': {'name': '协议封禁', 'description': '禁止特定协议'},
    'rate_limit': {'name': '流量限制', 'description': '限制连接频率'}
}

# 协议类型
PROTOCOLS = ['TCP', 'UDP', 'ICMP', 'HTTP', 'HTTPS', 'FTP', 'SSH', 'DNS', 'OTHER']

# 风险等级
RISK_LEVELS = {
    '低': {'color': '#52c41a', 'icon': 'check-circle'},
    '中': {'color': '#faad14', 'icon': 'warning'},
    '高': {'color': '#f5222d', 'icon': 'close-circle'}
}
