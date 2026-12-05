"""
网络恶意流量分类系统 - Flask Web应用
主入口文件
"""
import os
import sys
import json
from datetime import datetime
from flask import Flask, render_template, request, jsonify, redirect, url_for, send_file
from werkzeug.utils import secure_filename
import pandas as pd
import numpy as np

# 添加项目路径
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import config
from utils import (
    DataPreprocessor, FeatureEngineer, create_sample_data,
    ModelTrainer, TrafficClassifier,
    DatabaseManager, ChartGenerator, ReportGenerator
)

# 初始化Flask应用
app = Flask(__name__)
app.config['SECRET_KEY'] = 'malicious-traffic-classification-system-2024'
app.config['UPLOAD_FOLDER'] = config.UPLOADS_DIR
app.config['MAX_CONTENT_LENGTH'] = config.MAX_FILE_SIZE * 1024 * 1024

# 初始化组件
db = DatabaseManager()
classifier = None

def allowed_file(filename):
    """检查文件扩展名"""
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in config.ALLOWED_EXTENSIONS


# ==================== 页面路由 ====================

@app.route('/')
def index():
    """首页"""
    return render_template('index.html')


@app.route('/upload')
def upload_page():
    """上传页面"""
    return render_template('upload.html')


@app.route('/dashboard')
def dashboard():
    """仪表盘"""
    return render_template('dashboard.html')


@app.route('/analysis')
def analysis():
    """分析页面"""
    return render_template('analysis.html')


@app.route('/defense')
def defense():
    """防御建议页面"""
    return render_template('defense.html')


@app.route('/rules')
def rules():
    """规则配置页面"""
    return render_template('rules.html')


@app.route('/training')
def training():
    """模型训练页面"""
    return render_template('training.html')


# ==================== API 路由 ====================

@app.route('/api/upload', methods=['POST'])
def upload_file():
    """上传CSV文件并分析"""
    try:
        if 'file' not in request.files:
            return jsonify({'success': False, 'error': '没有文件'})
        
        file = request.files['file']
        if file.filename == '':
            return jsonify({'success': False, 'error': '没有选择文件'})
        
        if not allowed_file(file.filename):
            return jsonify({'success': False, 'error': '只支持CSV格式'})
        
        # 保存文件
        filename = secure_filename(file.filename)
        timestamp = datetime.now().strftime('%Y%m%d%H%M%S')
        filename = f"{timestamp}_{filename}"
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(filepath)
        
        # 处理数据
        result = process_traffic_file(filepath, filename)
        
        return jsonify({
            'success': True,
            'data': result,
            'filename': filename
        })
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@app.route('/api/sample-data')
def get_sample_data():
    """生成并处理示例数据"""
    try:
        # 生成示例数据
        df = create_sample_data()
        filepath = os.path.join(config.DATA_DIR, 'sample_traffic.csv')
        df.to_csv(filepath, index=False)
        
        result = process_traffic_file(filepath, 'sample_traffic.csv')
        
        return jsonify({
            'success': True,
            'data': result
        })
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@app.route('/api/stats')
def get_stats():
    """获取统计数据"""
    try:
        stats = db.get_traffic_stats()
        chart_data = ChartGenerator.process_traffic_stats(stats)
        
        return jsonify({
            'success': True,
            'stats': stats,
            'charts': chart_data
        })
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@app.route('/api/records')
def get_records():
    """获取流量记录"""
    try:
        limit = int(request.args.get('limit', 100))
        offset = int(request.args.get('offset', 0))
        attack_type = request.args.get('attack_type')
        
        records = db.get_traffic_records(limit=limit, offset=offset, attack_type=attack_type)
        
        return jsonify({
            'success': True,
            'records': records,
            'total': len(records)
        })
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@app.route('/api/record/<int:record_id>')
def get_record_detail(record_id):
    """获取单条记录详情"""
    try:
        conn = db.get_connection()
        cursor = conn.execute('SELECT * FROM traffic_records WHERE id = ?', (record_id,))
        row = cursor.fetchone()
        conn.close()
        
        if row:
            record = dict(row)
            # 获取防御建议
            attack_type = record.get('predicted_type')
            recommendations = db.get_defense_recommendations(attack_type) if attack_type else None
            
            return jsonify({
                'success': True,
                'record': record,
                'recommendations': recommendations
            })
        else:
            return jsonify({'success': False, 'error': '记录不存在'})
            
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@app.route('/api/analyze', methods=['POST'])
def analyze_single():
    """分析单条流量"""
    try:
        data = request.get_json()
        
        # 使用 TrafficClassifier 进行预测
        if classifier and classifier.model:
            result = classifier.predict_single(data)
        else:
            # 使用规则判断
            result = simple_classify(data)
        
        # 检查自定义规则
        rules = db.get_rules()
        for rule in rules:
            if db.test_rule(rule, data):
                result['blocked_by_rule'] = True
                result['rule_name'] = rule.get('rule_name', rule['rule_type'])
                break
        
        return jsonify({
            'success': True,
            'result': result
        })
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@app.route('/api/defense/<attack_type>')
def get_defense(attack_type):
    """获取防御建议"""
    try:
        recommendations = db.get_defense_recommendations(attack_type)
        
        if not recommendations:
            recommendations = ReportGenerator.generate_defense_suggestions(attack_type)
        
        return jsonify({
            'success': True,
            'recommendations': recommendations
        })
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@app.route('/api/defense/all')
def get_all_defense():
    """获取所有防御建议"""
    try:
        recommendations = db.get_all_defense_recommendations()
        return jsonify({
            'success': True,
            'recommendations': recommendations
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@app.route('/api/export/report')
def export_report():
    """导出分析报告"""
    try:
        stats = db.get_traffic_stats()
        recommendations = db.get_all_defense_recommendations()
        
        report = ReportGenerator.generate_text_report(stats, recommendations)
        
        # 保存报告
        timestamp = datetime.now().strftime('%Y%m%d%H%M%S')
        report_path = os.path.join(config.DATA_DIR, f'report_{timestamp}.txt')
        
        with open(report_path, 'w', encoding='utf-8') as f:
            f.write(report)
        
        return send_file(report_path, as_attachment=True, download_name=f'流量分析报告_{timestamp}.txt')
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


# ==================== 规则管理 API ====================

@app.route('/api/rules', methods=['GET'])
def get_rules():
    """获取规则列表"""
    try:
        rules = db.get_rules(enabled_only=False)
        return jsonify({
            'success': True,
            'rules': rules
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@app.route('/api/rules', methods=['POST'])
def add_rule():
    """添加规则"""
    try:
        data = request.get_json()
        
        rule_id = db.save_rule(
            rule_type=data.get('rule_type'),
            rule_config=data.get('rule_config', {}),
            rule_name=data.get('rule_name'),
            priority=data.get('priority', 0),
            description=data.get('description')
        )
        
        return jsonify({
            'success': True,
            'rule_id': rule_id
        })
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@app.route('/api/rules/<int:rule_id>', methods=['PUT'])
def update_rule(rule_id):
    """更新规则"""
    try:
        data = request.get_json()
        db.update_rule(rule_id, **data)
        
        return jsonify({'success': True})
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@app.route('/api/rules/<int:rule_id>', methods=['DELETE'])
def delete_rule(rule_id):
    """删除规则"""
    try:
        db.delete_rule(rule_id)
        return jsonify({'success': True})
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@app.route('/api/rules/test', methods=['POST'])
def test_rule():
    """测试规则"""
    try:
        data = request.get_json()
        rule = data.get('rule')
        traffic = data.get('traffic')
        
        triggered = db.test_rule(rule, traffic)
        
        return jsonify({
            'success': True,
            'triggered': triggered,
            'message': '规则已触发' if triggered else '规则未触发'
        })
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@app.route('/api/rules/export')
def export_rules():
    """导出规则"""
    try:
        rules_json = db.export_rules()
        
        timestamp = datetime.now().strftime('%Y%m%d%H%M%S')
        rules_path = os.path.join(config.DATA_DIR, f'rules_{timestamp}.json')
        
        with open(rules_path, 'w', encoding='utf-8') as f:
            f.write(rules_json)
        
        return send_file(rules_path, as_attachment=True, download_name=f'防火墙规则_{timestamp}.json')
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@app.route('/api/rules/import', methods=['POST'])
def import_rules():
    """导入规则"""
    try:
        if 'file' not in request.files:
            return jsonify({'success': False, 'error': '没有文件'})
        
        file = request.files['file']
        rules_json = file.read().decode('utf-8')
        
        count = db.import_rules(rules_json)
        
        return jsonify({
            'success': True,
            'imported_count': count
        })
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


# ==================== 模型训练 API ====================

@app.route('/api/train', methods=['POST'])
def train_model():
    """训练模型"""
    try:
        global classifier
        
        # 使用示例数据训练
        df = create_sample_data()
        
        # 数据预处理
        preprocessor = DataPreprocessor()
        df = preprocessor.full_preprocess(df)
        
        # 特征工程
        feature_engineer = FeatureEngineer()
        df = feature_engineer.extract_features(df)
        
        # 训练模型
        trainer = ModelTrainer()
        X_train, X_test, y_train, y_test = trainer.prepare_data(df)
        
        # 训练所有模型
        results = trainer.train_all_models(X_train, y_train)
        
        # 选择最佳模型
        best = trainer.select_best_model(results, X_test, y_test)
        
        # 评估最佳模型
        metrics = trainer.evaluate_model(best['model'], X_test, y_test)
        
        # 保存模型
        trainer.save_model(best['model'], config.DEFAULT_MODEL_PATH)
        
        # 加载分类器
        classifier = TrafficClassifier(config.DEFAULT_MODEL_PATH)
        
        # 保存训练日志
        db.save_training_log(
            model_name=best['name'],
            algorithm=best['name'],
            metrics=metrics,
            dataset_info={'samples': len(df)}
        )
        
        return jsonify({
            'success': True,
            'best_model': best['name'],
            'metrics': metrics,
            'model_saved': True
        })
        
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


@app.route('/api/training/logs')
def get_training_logs():
    """获取训练日志"""
    try:
        logs = db.get_training_logs()
        return jsonify({
            'success': True,
            'logs': logs
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})


# ==================== 辅助函数 ====================

def process_traffic_file(filepath, filename):
    """处理流量文件"""
    global classifier
    
    # 加载数据
    preprocessor = DataPreprocessor()
    df = preprocessor.load_data(filepath)
    
    # 数据预处理
    df = preprocessor.full_preprocess(df)
    
    # 特征工程
    feature_engineer = FeatureEngineer()
    df = feature_engineer.extract_features(df)
    
    # 预测
    if classifier and classifier.model:
        predictions, probabilities = classifier.predict(df)
    else:
        # 使用简单规则预测
        predictions, probabilities = simple_predict(df)
    
    # 添加预测结果
    df['predicted_label'] = predictions
    df['predicted_type'] = [config.ATTACK_TYPES.get(p, {}).get('name', '未知') for p in predictions]
    df['risk_level'] = [config.ATTACK_TYPES.get(p, {}).get('risk_level', '未知') for p in predictions]
    
    if probabilities is not None:
        df['confidence'] = [max(p) for p in probabilities]
    else:
        df['confidence'] = [1.0] * len(df)
    
    df['source_file'] = filename
    
    # 保存到数据库
    records = df.to_dict('records')
    db.save_traffic_records(records)
    
    # 生成统计
    stats = db.get_traffic_stats()
    chart_data = ChartGenerator.process_traffic_stats(stats)
    
    return {
        'total_records': len(df),
        'normal_count': int((df['predicted_label'] == 0).sum()),
        'attack_count': int((df['predicted_label'] > 0).sum()),
        'stats': stats,
        'charts': chart_data,
        'recent_records': df.head(20).to_dict('records')
    }


def simple_predict(df):
    """简单规则预测"""
    predictions = []
    probabilities = []
    
    for _, row in df.iterrows():
        # 基于特征的简单规则
        pred, prob = simple_classify_with_features(row)
        predictions.append(pred)
        probabilities.append(prob)
    
    return np.array(predictions), np.array(probabilities)


def simple_classify(data):
    """简单规则分类单条数据"""
    packet_count = data.get('packet_count', 0)
    packet_length = data.get('packet_length', 0)
    duration = data.get('duration', 1)
    protocol = str(data.get('protocol', '')).upper()
    dst_port = data.get('dst_port', 0)
    
    # DDoS检测: 大量小包
    if packet_count > 500 and packet_length < 256:
        label = 1
    # 端口扫描: 单包扫描多个端口
    elif packet_count == 1 and dst_port < 1024:
        label = 2
    # 暴力破解: SSH端口异常流量
    elif dst_port == 22 and packet_count > 10:
        label = 3
    # SQL注入: HTTP协议大包
    elif protocol == 'HTTP' and packet_length > 500:
        label = 4
    # 爬虫: 多次请求
    elif packet_count > 50 and protocol in ['HTTP', 'HTTPS']:
        label = 5
    else:
        label = 0
    
    return {
        'predicted_label': label,
        'predicted_type': config.ATTACK_TYPES.get(label, {}).get('name', '未知'),
        'risk_level': config.ATTACK_TYPES.get(label, {}).get('risk_level', '未知'),
        'confidence': 0.85
    }


def simple_classify_with_features(row):
    """基于特征的简单分类"""
    packet_count = row.get('packet_count', 0)
    packet_length = row.get('packet_length', 100)
    duration = row.get('duration', 1)
    protocol = str(row.get('protocol', 'TCP')).upper()
    dst_port = row.get('dst_port', 80)
    
    # DDoS检测
    if packet_count > 500 and packet_length < 256:
        return 1, [0.1, 0.7, 0.1, 0.05, 0.02, 0.02, 0.01]
    
    # 端口扫描
    if packet_count == 1 and dst_port < 1024:
        return 2, [0.1, 0.05, 0.7, 0.05, 0.05, 0.03, 0.02]
    
    # 暴力破解
    if dst_port == 22 and packet_count > 10:
        return 3, [0.1, 0.05, 0.05, 0.7, 0.05, 0.03, 0.02]
    
    # SQL注入
    if protocol == 'HTTP' and packet_length > 500:
        return 4, [0.1, 0.05, 0.05, 0.05, 0.7, 0.03, 0.02]
    
    # 爬虫
    if packet_count > 50 and protocol in ['HTTP', 'HTTPS']:
        return 5, [0.2, 0.1, 0.1, 0.1, 0.1, 0.35, 0.05]
    
    # 正常流量
    return 0, [0.95, 0.01, 0.01, 0.01, 0.01, 0.005, 0.005]


# ==================== 启动应用 ====================

if __name__ == '__main__':
    # 确保目录存在
    os.makedirs(config.UPLOADS_DIR, exist_ok=True)
    os.makedirs(config.DATA_DIR, exist_ok=True)
    os.makedirs(config.MODELS_DIR, exist_ok=True)
    
    # 尝试加载已训练的模型
    if os.path.exists(config.DEFAULT_MODEL_PATH):
        try:
            classifier = TrafficClassifier(config.DEFAULT_MODEL_PATH)
            print(f"已加载模型: {config.DEFAULT_MODEL_PATH}")
        except Exception as e:
            print(f"模型加载失败: {e}")
    
    # 启动服务器
    print("=" * 50)
    print("网络恶意流量分类系统")
    print("访问地址: http://127.0.0.1:5000")
    print("=" * 50)
    
    app.run(debug=True, host='0.0.0.0', port=5000)
