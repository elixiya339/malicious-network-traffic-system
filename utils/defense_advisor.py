"""
可视化模块 - 生成图表数据
"""
import json
from datetime import datetime, timedelta
import config


class ChartGenerator:
    """图表生成器"""
    
    @staticmethod
    def generate_pie_chart_data(data, title):
        """
        生成饼图数据
        data: [{'name': '正常流量', 'value': 500}, ...]
        """
        return {
            'title': title,
            'data': data
        }
    
    @staticmethod
    def generate_bar_chart_data(data, title, x_name='类别', y_name='数量'):
        """
        生成柱状图数据
        data: [{'name': 'TCP', 'value': 300}, ...]
        """
        return {
            'title': title,
            'data': data,
            'x_name': x_name,
            'y_name': y_name
        }
    
    @staticmethod
    def generate_line_chart_data(data, title, x_name='时间', y_name='数量'):
        """
        生成折线图数据
        data: [{'time': '10:00', 'value': 100}, ...]
        """
        return {
            'title': title,
            'data': data,
            'x_name': x_name,
            'y_name': y_name
        }
    
    @staticmethod
    def process_traffic_stats(stats):
        """
        处理统计数据，生成可视化所需的格式
        """
        result = {}
        
        # 1. 正常/恶意流量占比 (饼图)
        overall = stats.get('overall', {})
        total = overall.get('total', 0) or 1
        normal_count = overall.get('normal_count', 0)
        attack_count = overall.get('attack_count', 0)
        
        result['traffic_ratio_pie'] = {
            'title': '正常/恶意流量占比',
            'data': [
                {'name': '正常流量', 'value': normal_count},
                {'name': '恶意流量', 'value': attack_count}
            ]
        }
        
        # 2. 攻击类型分布 (饼图)
        by_type = stats.get('by_type', [])
        result['attack_type_pie'] = {
            'title': '攻击类型分布',
            'data': [{'name': item['predicted_type'], 'value': item['count']} 
                    for item in by_type if item['predicted_type']]
        }
        
        # 3. 协议类型分布 (柱状图)
        by_protocol = stats.get('by_protocol', [])
        result['protocol_bar'] = {
            'title': '协议类型分布',
            'data': [{'name': item['protocol'] or '未知', 'value': item['count']} 
                    for item in by_protocol],
            'x_name': '协议类型',
            'y_name': '流量数量'
        }
        
        # 4. 风险等级分布 (饼图)
        by_risk = stats.get('by_risk', [])
        result['risk_level_pie'] = {
            'title': '风险等级分布',
            'data': [{'name': item['risk_level'] or '未知', 'value': item['count']} 
                    for item in by_risk]
        }
        
        # 5. Top5 源IP (水平柱状图)
        top_src_ip = stats.get('top_src_ip', [])[:5]
        result['top_src_ip_bar'] = {
            'title': 'Top 5 源IP',
            'data': [{'name': item['src_ip'], 'value': item['count']} 
                    for item in top_src_ip],
            'x_name': '访问次数',
            'y_name': '源IP地址'
        }
        
        # 6. Top5 目的端口 (柱状图)
        top_dst_port = stats.get('top_dst_port', [])[:5]
        result['top_dst_port_bar'] = {
            'title': 'Top 5 目的端口',
            'data': [{'name': f"端口 {item['dst_port']}", 'value': item['count']} 
                    for item in top_dst_port],
            'x_name': '端口号',
            'y_name': '访问次数'
        }
        
        # 7. 生成时间序列折线图 (模拟数据)
        result['timeline_line'] = ChartGenerator._generate_timeline_data(by_type)
        
        # 8. 可能的危害说明
        result['risk_explanations'] = ChartGenerator._generate_risk_explanations(by_type)
        
        return result
    
    @staticmethod
    def _generate_timeline_data(by_type):
        """生成时间线数据"""
        # 模拟过去24小时的数据
        hours = [(datetime.now() - timedelta(hours=i)).strftime('%H:00') 
                for i in range(23, -1, -1)]
        
        # 按攻击类型生成模拟趋势
        timeline_data = []
        for attack_type_info in by_type:
            if attack_type_info['predicted_type'] and attack_type_info['predicted_type'] != '正常流量':
                base_value = attack_type_info['count'] // 10
                series = {
                    'name': attack_type_info['predicted_type'],
                    'data': [
                        {
                            'time': hour,
                            'value': max(0, base_value + int((hash(hour + attack_type_info['predicted_type']) % 100) - 50))
                        }
                        for hour in hours
                    ]
                }
                timeline_data.append(series)
        
        return {
            'title': '流量趋势分析',
            'data': timeline_data,
            'x_name': '时间',
            'y_name': '流量数量'
        }
    
    @staticmethod
    def _generate_risk_explanations(by_type):
        """生成风险说明"""
        explanations = {}
        
        attack_info = {
            'DDoS攻击': {
                '危害': '可能导致服务器带宽耗尽、服务不可用、业务中断',
                '影响': '高 - 可能影响整个网站访问',
                '建议立即行动': '启用流量限制，联系ISP或CDN服务商'
            },
            '端口扫描': {
                '危害': '探测网络漏洞，为后续攻击做准备',
                '影响': '中 - 可能暴露潜在安全弱点',
                '建议立即行动': '检查防火墙规则，关闭不必要的端口'
            },
            '暴力破解': {
                '危害': '尝试非法登录，可能导致账户被盗',
                '影响': '高 - 直接威胁账户安全',
                '建议立即行动': '锁定可疑账户，启用登录失败保护'
            },
            'SQL注入': {
                '危害': '可能导致数据库泄露、网页篡改',
                '影响': '高 - 可能造成严重数据安全事故',
                '建议立即行动': '检查所有输入参数，部署WAF防护'
            },
            '爬虫': {
                '危害': '大量消耗服务器资源，可能泄露数据',
                '影响': '低-中 - 主要影响服务器性能',
                '建议立即行动': '分析爬虫特征，添加访问限制'
            },
            'XSS攻击': {
                '危害': '窃取用户Cookie、会话劫持',
                '影响': '中 - 威胁用户账户安全',
                '建议立即行动': '清理恶意脚本，启用内容安全策略'
            },
            '恶意软件': {
                '危害': '可能导致系统被控、数据被窃',
                '影响': '高 - 严重威胁系统安全',
                '建议立即行动': '隔离主机，全面病毒扫描'
            }
        }
        
        for item in by_type:
            attack_type = item['predicted_type']
            if attack_type in attack_info:
                explanations[attack_type] = {
                    'count': item['count'],
                    **attack_info[attack_type]
                }
        
        return explanations


class ReportGenerator:
    """报告生成器"""
    
    @staticmethod
    def generate_text_report(stats, recommendations):
        """生成文本格式报告"""
        lines = []
        lines.append("=" * 60)
        lines.append("       网络恶意流量分类分析报告")
        lines.append("=" * 60)
        lines.append(f"生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append("")
        
        # 总体统计
        overall = stats.get('overall', {})
        lines.append("【一、总体统计】")
        lines.append(f"  总流量记录数: {overall.get('total', 0)}")
        lines.append(f"  正常流量: {overall.get('normal_count', 0)}")
        lines.append(f"  恶意流量: {overall.get('attack_count', 0)}")
        lines.append("")
        
        # 攻击类型统计
        by_type = stats.get('by_type', [])
        if by_type:
            lines.append("【二、攻击类型分布】")
            for item in by_type:
                lines.append(f"  - {item['predicted_type']}: {item['count']} 次")
            lines.append("")
        
        # 协议分布
        by_protocol = stats.get('by_protocol', [])
        if by_protocol:
            lines.append("【三、协议类型分布】")
            for item in by_protocol:
                lines.append(f"  - {item['protocol']}: {item['count']} 次")
            lines.append("")
        
        # 防御建议
        if recommendations:
            lines.append("【四、防御建议】")
            for rec in recommendations:
                attack_type = rec.get('attack_type', '未知')
                lines.append(f"\n  {attack_type}:")
                lines.append("    临时处置:")
                for action in rec.get('immediate', []):
                    lines.append(f"      • {action}")
                lines.append("    长期加固:")
                for action in rec.get('long_term', []):
                    lines.append(f"      • {action}")
            lines.append("")
        
        lines.append("=" * 60)
        lines.append("                    报告结束")
        lines.append("=" * 60)
        
        return "\n".join(lines)
    
    @staticmethod
    def generate_defense_suggestions(attack_type):
        """生成针对特定攻击类型的防御建议"""
        attack_info = config.DEFENSE_RECOMMENDATIONS.get(attack_type, {})
        
        if not attack_info:
            return {
                'attack_type': attack_type,
                'immediate': ['暂无建议'],
                'long_term': ['暂无建议']
            }
        
        return {
            'attack_type': attack_type,
            'immediate': attack_info.get('immediate', []),
            'long_term': attack_info.get('long_term', [])
        }
