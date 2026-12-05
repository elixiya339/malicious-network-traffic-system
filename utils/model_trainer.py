"""
模型训练模块 - 机器学习模型训练与优化
"""
import pandas as pd
import numpy as np
import joblib
import os
from sklearn.model_selection import train_test_split, GridSearchCV, cross_val_score
from sklearn.ensemble import RandomForestClassifier
from sklearn.svm import SVC
from sklearn.tree import DecisionTreeClassifier
from sklearn.metrics import (accuracy_score, precision_score, recall_score, 
                             f1_score, classification_report, confusion_matrix)
import config

class ModelTrainer:
    """模型训练器"""
    
    def __init__(self):
        self.models = {}
        self.best_model = None
        self.best_model_name = None
        self.feature_columns = []
        
    def prepare_data(self, df, target_column='label', test_size=0.2, random_state=42):
        """准备训练数据"""
        # 分离特征和标签
        if target_column not in df.columns:
            raise ValueError(f"目标列 '{target_column}' 不存在于数据中")
        
        X = df.drop(columns=[target_column, 'attack_type', 'src_ip', 'dst_ip'], errors='ignore')
        y = df[target_column]
        
        # 移除非数值列
        X = X.select_dtypes(include=[np.number])
        
        self.feature_columns = X.columns.tolist()
        
        # 划分训练集和测试集
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=test_size, random_state=random_state, stratify=y
        )
        
        return X_train, X_test, y_train, y_test
    
    def train_random_forest(self, X_train, y_train, params=None):
        """训练随机森林模型"""
        default_params = config.MODEL_CONFIG['algorithms']['random_forest']
        if params:
            default_params.update(params)
        
        model = RandomForestClassifier(**default_params)
        model.fit(X_train, y_train)
        
        self.models['random_forest'] = model
        return model
    
    def train_svm(self, X_train, y_train, params=None):
        """训练SVM模型"""
        default_params = config.MODEL_CONFIG['algorithms']['svm']
        if params:
            default_params.update(params)
        
        model = SVC(**default_params, probability=True)
        model.fit(X_train, y_train)
        
        self.models['svm'] = model
        return model
    
    def train_decision_tree(self, X_train, y_train, params=None):
        """训练决策树模型"""
        default_params = config.MODEL_CONFIG['algorithms']['decision_tree']
        if params:
            default_params.update(params)
        
        model = DecisionTreeClassifier(**default_params)
        model.fit(X_train, y_train)
        
        self.models['decision_tree'] = model
        return model
    
    def grid_search_optimize(self, model_name, X_train, y_train):
        """网格搜索优化"""
        cv_folds = config.MODEL_CONFIG['cv_folds']
        
        if model_name == 'random_forest':
            param_grid = {
                'n_estimators': [50, 100, 200],
                'max_depth': [5, 10, 15, None],
                'min_samples_split': [2, 5, 10]
            }
            base_model = RandomForestClassifier(random_state=42)
        elif model_name == 'svm':
            param_grid = {
                'C': [0.1, 1, 10],
                'kernel': ['rbf', 'linear'],
                'gamma': ['scale', 'auto']
            }
            base_model = SVC(probability=True, random_state=42)
        elif model_name == 'decision_tree':
            param_grid = {
                'max_depth': [5, 10, 15, None],
                'min_samples_split': [2, 5, 10],
                'min_samples_leaf': [1, 2, 4]
            }
            base_model = DecisionTreeClassifier(random_state=42)
        else:
            return None
        
        grid_search = GridSearchCV(
            base_model, param_grid, cv=cv_folds, scoring='f1_weighted', n_jobs=-1
        )
        grid_search.fit(X_train, y_train)
        
        optimized_model = grid_search.best_estimator_
        self.models[f'{model_name}_optimized'] = optimized_model
        
        return {
            'model': optimized_model,
            'best_params': grid_search.best_params_,
            'best_score': grid_search.best_score_
        }
    
    def cross_validate(self, model, X_train, y_train):
        """5折交叉验证"""
        cv_scores = cross_val_score(
            model, X_train, y_train, 
            cv=config.MODEL_CONFIG['cv_folds'], 
            scoring='accuracy'
        )
        return {
            'mean_accuracy': cv_scores.mean(),
            'std_accuracy': cv_scores.std(),
            'fold_scores': cv_scores.tolist()
        }
    
    def evaluate_model(self, model, X_test, y_test):
        """评估模型性能"""
        y_pred = model.predict(X_test)
        
        metrics = {
            'accuracy': accuracy_score(y_test, y_pred),
            'precision': precision_score(y_test, y_pred, average='weighted'),
            'recall': recall_score(y_test, y_pred, average='weighted'),
            'f1_score': f1_score(y_test, y_pred, average='weighted'),
            'classification_report': classification_report(y_test, y_pred, target_names=[
                config.ATTACK_TYPES.get(i, {}).get('name', f'类型{i}') 
                for i in sorted(y_test.unique())
            ]),
            'confusion_matrix': confusion_matrix(y_test, y_pred).tolist()
        }
        
        return metrics
    
    def train_all_models(self, X_train, y_train):
        """训练所有模型"""
        results = {}
        
        print("开始训练随机森林模型...")
        rf_model = self.train_random_forest(X_train, y_train)
        rf_cv = self.cross_validate(rf_model, X_train, y_train)
        results['random_forest'] = {
            'model': rf_model,
            'cv_score': rf_cv
        }
        
        print("开始训练SVM模型...")
        svm_model = self.train_svm(X_train, y_train)
        svm_cv = self.cross_validate(svm_model, X_train, y_train)
        results['svm'] = {
            'model': svm_model,
            'cv_score': svm_cv
        }
        
        print("开始训练决策树模型...")
        dt_model = self.train_decision_tree(X_train, y_train)
        dt_cv = self.cross_validate(dt_model, X_train, y_train)
        results['decision_tree'] = {
            'model': dt_model,
            'cv_score': dt_cv
        }
        
        return results
    
    def select_best_model(self, model_results, X_test, y_test):
        """选择最佳模型"""
        best_score = 0
        best_name = None
        best_model = None
        
        for name, result in model_results.items():
            metrics = self.evaluate_model(result['model'], X_test, y_test)
            if metrics['f1_score'] > best_score:
                best_score = metrics['f1_score']
                best_name = name
                best_model = result['model']
        
        self.best_model = best_model
        self.best_model_name = best_name
        
        return {
            'model': best_model,
            'name': best_name,
            'score': best_score
        }
    
    def save_model(self, model, model_path):
        """保存模型"""
        os.makedirs(os.path.dirname(model_path), exist_ok=True)
        
        model_data = {
            'model': model,
            'feature_columns': self.feature_columns,
            'model_name': self.best_model_name
        }
        
        joblib.dump(model_data, model_path)
        return model_path
    
    def load_model(self, model_path):
        """加载模型"""
        if not os.path.exists(model_path):
            raise FileNotFoundError(f"模型文件不存在: {model_path}")
        
        model_data = joblib.load(model_path)
        self.best_model = model_data['model']
        self.feature_columns = model_data.get('feature_columns', [])
        self.best_model_name = model_data.get('model_name', 'unknown')
        
        return model_data


class TrafficClassifier:
    """流量分类器 - 使用训练好的模型进行预测"""
    
    def __init__(self, model_path=None):
        self.model = None
        self.feature_columns = []
        if model_path:
            self.load_model(model_path)
    
    def load_model(self, model_path):
        """加载模型"""
        model_data = joblib.load(model_path)
        self.model = model_data['model']
        self.feature_columns = model_data.get('feature_columns', [])
    
    def predict(self, df):
        """预测流量类别"""
        if self.model is None:
            raise ValueError("模型未加载")
        
        # 准备特征
        X = df.drop(columns=['attack_type', 'src_ip', 'dst_ip', 'label'], errors='ignore')
        X = X.select_dtypes(include=[np.number])
        
        # 确保特征顺序一致
        if self.feature_columns:
            for col in self.feature_columns:
                if col not in X.columns:
                    X[col] = 0
            X = X[self.feature_columns]
        
        # 预测
        predictions = self.model.predict(X)
        
        # 获取概率（如果支持）
        probabilities = None
        if hasattr(self.model, 'predict_proba'):
            probabilities = self.model.predict_proba(X)
        
        return predictions, probabilities
    
    def predict_single(self, features_dict):
        """单条流量预测"""
        df = pd.DataFrame([features_dict])
        prediction, probability = self.predict(df)
        
        attack_type = config.ATTACK_TYPES.get(prediction[0], {}).get('name', '未知')
        risk_level = config.ATTACK_TYPES.get(prediction[0], {}).get('risk_level', '未知')
        
        result = {
            'predicted_type': attack_type,
            'predicted_label': int(prediction[0]),
            'risk_level': risk_level,
            'confidence': float(probability[0].max()) if probability is not None else None
        }
        
        return result
