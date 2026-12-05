"""
数据处理模块 - 数据清洗与预处理
"""
import pandas as pd
import numpy as np
from sklearn.preprocessing import StandardScaler, MinMaxScaler, LabelEncoder
import config

class DataPreprocessor:
    """数据预处理器"""
    
    def __init__(self):
        self.scaler = None
        self.label_encoder = LabelEncoder()
        self.feature_names = []
        
    def load_data(self, file_path):
        """加载CSV数据"""
        try:
            df = pd.read_csv(file_path)
            return df
        except Exception as e:
            raise Exception(f"数据加载失败: {str(e)}")
    
    def load_data_from_string(self, csv_string):
        """从字符串加载CSV数据"""
        from io import StringIO
        try:
            df = pd.read_csv(StringIO(csv_string))
            return df
        except Exception as e:
            raise Exception(f"数据解析失败: {str(e)}")
    
    def get_data_info(self, df):
        """获取数据基本信息"""
        info = {
            'total_rows': len(df),
            'total_columns': len(df.columns),
            'columns': list(df.columns),
            'missing_values': df.isnull().sum().to_dict(),
            'duplicate_rows': df.duplicated().sum(),
            'dtypes': df.dtypes.to_dict()
        }
        return info
    
    def handle_missing_values(self, df, method='median'):
        """处理缺失值"""
        df_clean = df.copy()
        
        for col in df_clean.columns:
            if df_clean[col].isnull().any():
                if df_clean[col].dtype in ['int64', 'float64']:
                    if method == 'mean':
                        df_clean[col].fillna(df_clean[col].mean(), inplace=True)
                    elif method == 'median':
                        df_clean[col].fillna(df_clean[col].median(), inplace=True)
                    else:
                        df_clean[col].fillna(df_clean[col].mode()[0], inplace=True)
                else:
                    df_clean[col].fillna(df_clean[col].mode()[0], inplace=True)
        
        return df_clean
    
    def remove_duplicates(self, df):
        """删除重复值"""
        return df.drop_duplicates()
    
    def remove_outliers(self, df, columns=None, threshold=3):
        """删除异常值 (基于Z-score)"""
        df_clean = df.copy()
        
        if columns is None:
            # 自动识别数值列
            columns = df_clean.select_dtypes(include=[np.number]).columns.tolist()
        
        # 移除标签列
        if 'label' in columns:
            columns.remove('label')
        
        for col in columns:
            if col in df_clean.columns and df_clean[col].dtype in ['int64', 'float64']:
                mean = df_clean[col].mean()
                std = df_clean[col].std()
                if std > 0:
                    z_scores = np.abs((df_clean[col] - mean) / std)
                    df_clean = df_clean[z_scores <= threshold]
        
        return df_clean
    
    def normalize(self, df, columns, method='standard'):
        """数据归一化"""
        df_normalized = df.copy()
        
        if method == 'standard':
            scaler = StandardScaler()
        else:
            scaler = MinMaxScaler()
        
        df_normalized[columns] = scaler.fit_transform(df_normalized[columns])
        self.scaler = scaler
        
        return df_normalized
    
    def encode_categorical(self, df, columns):
        """编码分类变量"""
        df_encoded = df.copy()
        
        for col in columns:
            if col in df_encoded.columns:
                df_encoded[col] = self.label_encoder.fit_transform(df_encoded[col].astype(str))
        
        return df_encoded
    
    def full_preprocess(self, df, normalize_method='standard'):
        """完整预处理流程"""
        # 1. 处理缺失值
        df = self.handle_missing_values(df, method=config.PREPROCESSING_CONFIG['fill_missing'])
        
        # 2. 删除重复值
        if config.PREPROCESSING_CONFIG['remove_duplicates']:
            df = self.remove_duplicates(df)
        
        # 3. 删除异常值
        if config.PREPROCESSING_CONFIG['remove_outliers']:
            df = self.remove_outliers(df, threshold=config.PREPROCESSING_CONFIG['outlier_threshold'])
        
        return df


class FeatureEngineer:
    """特征工程处理器"""
    
    def __init__(self):
        self.feature_columns = []
        
    def extract_features(self, df):
        """
        从流量数据中提取特征
        基于CIC-IDS2017/CSE-CIC-IDS2018数据集的特征工程
        """
        df_features = df.copy()
        
        # 数值特征
        numerical_features = config.FEATURE_CONFIG['numerical_features']
        categorical_features = config.FEATURE_CONFIG['categorical_features']
        
        # 添加衍生特征
        df_features = self._add_engineered_features(df_features)
        
        # 协议类型编码
        if 'protocol' in df_features.columns:
            df_features = self._encode_protocol(df_features)
        
        self.feature_columns = [col for col in df_features.columns 
                                if col not in ['label', 'attack_type', 'src_ip', 'dst_ip']]
        
        return df_features
    
    def _add_engineered_features(self, df):
        """添加工程特征"""
        # 平均包长度
        if 'packet_length' in df.columns:
            df['packet_length_mean'] = df['packet_length']
            df['packet_length_std'] = df['packet_length'].std() if 'packet_length' in df.columns else 0
        
        # 包传输频率
        if 'packet_count' in df.columns and 'duration' in df.columns:
            df['packet_rate'] = df['packet_count'] / (df['duration'] + 1)  # +1 避免除零
        
        # 字节比
        if 'packet_length' in df.columns and 'packet_count' in df.columns:
            df['bytes_ratio'] = df['packet_length'] / (df['packet_count'] + 1)
        
        # 端口特征
        if 'src_port' in df.columns:
            df['src_port_category'] = self._categorize_port(df['src_port'])
        if 'dst_port' in df.columns:
            df['dst_port_category'] = self._categorize_port(df['dst_port'])
        
        return df
    
    def _categorize_port(self, port_series):
        """端口分类"""
        def port_category(port):
            if port < 1024:
                return 'well_known'  # 知名端口
            elif port < 49152:
                return 'registered'   # 注册端口
            else:
                return 'dynamic'     # 动态端口
        
        return port_series.apply(port_category)
    
    def _encode_protocol(self, df):
        """协议编码"""
        protocol_mapping = {
            'TCP': 6, 'UDP': 17, 'ICMP': 1, 
            'HTTP': 80, 'HTTPS': 443, 'FTP': 21,
            'SSH': 22, 'DNS': 53, 'OTHER': 0
        }
        
        if 'protocol' in df.columns:
            df['protocol_encoded'] = df['protocol'].map(
                lambda x: protocol_mapping.get(str(x).upper(), 0)
            )
        
        return df
    
    def get_feature_importance(self, model, feature_names=None):
        """获取特征重要性"""
        if feature_names is None:
            feature_names = self.feature_columns
        
        if hasattr(model, 'feature_importances_'):
            importances = model.feature_importances_
            feature_importance = pd.DataFrame({
                'feature': feature_names,
                'importance': importances
            }).sort_values('importance', ascending=False)
            return feature_importance
        elif hasattr(model, 'coef_'):
            importances = np.abs(model.coef_).mean(axis=0)
            feature_importance = pd.DataFrame({
                'feature': feature_names[:len(importances)],
                'importance': importances
            }).sort_values('importance', ascending=False)
            return feature_importance
        else:
            return None
    
    def select_top_features(self, feature_importance, top_n=10):
        """选择最重要的特征"""
        if feature_importance is not None:
            return feature_importance.head(top_n)['feature'].tolist()
        return self.feature_columns[:top_n]


def create_sample_data():
    """
    创建示例流量数据
    用于测试和演示
    """
    np.random.seed(42)
    n_samples = 1000
    
    # 正常流量
    normal_data = {
        'src_ip': [f'192.168.1.{np.random.randint(1, 255)}' for _ in range(n_samples // 2)],
        'dst_ip': [f'10.0.0.{np.random.randint(1, 50)}' for _ in range(n_samples // 2)],
        'src_port': np.random.randint(1024, 65535, n_samples // 2),
        'dst_port': np.random.choice([80, 443, 22, 3306, 8080], n_samples // 2),
        'protocol': np.random.choice(['TCP', 'UDP', 'HTTP'], n_samples // 2),
        'packet_length': np.random.randint(64, 1500, n_samples // 2),
        'packet_count': np.random.randint(1, 100, n_samples // 2),
        'duration': np.random.uniform(0.1, 10, n_samples // 2),
        'label': [0] * (n_samples // 2),
        'attack_type': ['正常流量'] * (n_samples // 2)
    }
    
    # DDoS攻击
    ddos_data = {
        'src_ip': [f'{np.random.randint(1, 255)}.{np.random.randint(1, 255)}.{np.random.randint(1, 255)}.{np.random.randint(1, 255)}' for _ in range(n_samples // 10)],
        'dst_ip': ['10.0.0.1'] * (n_samples // 10),
        'src_port': np.random.randint(1, 65535, n_samples // 10),
        'dst_port': [80] * (n_samples // 10),
        'protocol': ['TCP'] * (n_samples // 10),
        'packet_length': np.random.randint(64, 256, n_samples // 10),
        'packet_count': np.random.randint(500, 2000, n_samples // 10),
        'duration': np.random.uniform(0.01, 1, n_samples // 10),
        'label': [1] * (n_samples // 10),
        'attack_type': ['DDoS攻击'] * (n_samples // 10)
    }
    
    # 端口扫描
    scan_data = {
        'src_ip': [f'203.0.113.{np.random.randint(1, 255)}' for _ in range(n_samples // 10)],
        'dst_ip': [f'10.0.0.{np.random.randint(1, 50)}' for _ in range(n_samples // 10)],
        'src_port': [np.random.randint(40000, 60000)] * (n_samples // 10),
        'dst_port': np.random.randint(1, 1024, n_samples // 10),
        'protocol': ['TCP'] * (n_samples // 10),
        'packet_length': np.random.randint(40, 100, n_samples // 10),
        'packet_count': [1] * (n_samples // 10),
        'duration': np.random.uniform(0.001, 0.1, n_samples // 10),
        'label': [2] * (n_samples // 10),
        'attack_type': ['端口扫描'] * (n_samples // 10)
    }
    
    # 暴力破解
    brute_data = {
        'src_ip': [f'198.51.100.{np.random.randint(1, 50)}' for _ in range(n_samples // 10)],
        'dst_ip': ['10.0.0.10'] * (n_samples // 10),
        'src_port': np.random.randint(50000, 65535, n_samples // 10),
        'dst_port': [22] * (n_samples // 10),
        'protocol': ['TCP'] * (n_samples // 10),
        'packet_length': np.random.randint(60, 120, n_samples // 10),
        'packet_count': [np.random.randint(5, 50)] * (n_samples // 10),
        'duration': np.random.uniform(1, 30, n_samples // 10),
        'label': [3] * (n_samples // 10),
        'attack_type': ['暴力破解'] * (n_samples // 10)
    }
    
    # SQL注入
    sql_data = {
        'src_ip': [f'192.168.2.{np.random.randint(1, 100)}' for _ in range(n_samples // 20)],
        'dst_ip': ['10.0.0.20'] * (n_samples // 20),
        'src_port': np.random.randint(40000, 65535, n_samples // 20),
        'dst_port': [80] * (n_samples // 20),
        'protocol': ['HTTP'] * (n_samples // 20),
        'packet_length': np.random.randint(200, 2000, n_samples // 20),
        'packet_count': [1] * (n_samples // 20),
        'duration': np.random.uniform(0.5, 5, n_samples // 20),
        'label': [4] * (n_samples // 20),
        'attack_type': ['SQL注入'] * (n_samples // 20)
    }
    
    # 爬虫
    crawler_data = {
        'src_ip': [f'66.249.{np.random.randint(64, 96)}.{np.random.randint(1, 255)}' for _ in range(n_samples // 20)],
        'dst_ip': ['10.0.0.5'] * (n_samples // 20),
        'src_port': np.random.randint(40000, 65535, n_samples // 20),
        'dst_port': [80, 443] * (n_samples // 40),
        'protocol': ['HTTP', 'HTTPS'] * (n_samples // 40),
        'packet_length': np.random.randint(100, 500, n_samples // 20),
        'packet_count': [np.random.randint(10, 100)] * (n_samples // 20),
        'duration': np.random.uniform(5, 60, n_samples // 20),
        'label': [5] * (n_samples // 20),
        'attack_type': ['爬虫'] * (n_samples // 20)
    }
    
    # 合并数据
    df = pd.DataFrame()
    for data in [normal_data, ddos_data, scan_data, brute_data, sql_data, crawler_data]:
        df = pd.concat([df, pd.DataFrame(data)], ignore_index=True)
    
    # 打乱顺序
    df = df.sample(frac=1).reset_index(drop=True)
    
    # 添加额外数值特征
    df['bytes_total'] = df['packet_length'] * df['packet_count']
    df['bytes_per_second'] = df['bytes_total'] / (df['duration'] + 0.001)
    
    return df
