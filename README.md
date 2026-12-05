<div align="center">

<img src="docs/screenshots/banner.png" alt="网络恶意流量分类系统" width="100%">

<p>
  <a href="#-项目简介">项目简介</a> ·
  <a href="#-核心功能">核心功能</a> ·
  <a href="#-界面预览">界面预览</a> ·
  <a href="#-快速开始">快速开始</a> ·
  <a href="#-技术栈">技术栈</a> ·
  <a href="#-数据格式">数据格式</a> ·
  <a href="#-常见问题">常见问题</a>
</p>

[![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-3.0-000000?logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![scikit-learn](https://img.shields.io/badge/scikit--learn-1.3-F7931E?logo=scikitlearn&logoColor=white)](https://scikit-learn.org/)
[![SQLite](https://img.shields.io/badge/SQLite-3-003B57?logo=sqlite&logoColor=white)](https://www.sqlite.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

</div>

---

## 📌 项目简介

**网络恶意流量分类系统** 是一个基于 Python + Flask 的 Web 应用，面向网络流量安全分析场景。它将 **数据预处理、特征工程、机器学习分类、可视化分析、防御建议与自定义防火墙规则** 整合到一个本地可运行的平台中，帮助用户快速判断一段网络流量是否安全、属于哪类攻击，并给出可落地的处置建议。

项目来源于毕业设计《基于机器学习的网络恶意流量分类系统开发》，代码完整、依赖清晰，适合作为课程设计、毕业设计参考或机器学习 Web 工程入门示例。

**它能做什么？**

- 上传 CSV 格式的流量数据，自动完成清洗、特征提取与分类预测
- 用饼图、柱状图、折线图直观展示流量分布、攻击类型与时间趋势
- 针对 DDoS、端口扫描、暴力破解等攻击给出「临时处置 + 长期加固」建议
- 自定义 IP 黑白名单、端口封禁、协议过滤、流量限制等安全规则
- 在网页上一键训练随机森林 / SVM / 决策树模型，并自动保存最佳模型

> 所有数据均保存在本地 SQLite 数据库中，不会上传至任何外部服务。

---

## ✨ 核心功能

### 1. 📊 系统仪表盘：一屏掌握安全态势

首页聚合展示总流量记录数、正常/恶意流量数量、恶意占比，并用环形图呈现攻击类型分布与风险等级分布，同时列出最近流量记录和威胁分析说明。点击「加载示例数据」即可一键体验完整流程。

<p align="center">
  <img src="docs/screenshots/dashboard.png" alt="系统仪表盘" width="92%">
</p>
<p align="center"><sub>图 1 · 系统仪表盘：流量概览、攻击分布与风险统计</sub></p>

### 2. ⬆️ 流量上传与分类：拖进去，出结果

支持拖拽或选择 CSV 文件（最大 50MB）上传。系统自动完成缺失值填充、重复值与异常值处理、标准化归一化和特征工程，再调用已训练模型进行预测，输出每条流量的攻击类型、风险等级与置信度。

<p align="center">
  <img src="docs/screenshots/upload.png" alt="流量上传与分析" width="92%">
</p>
<p align="center"><sub>图 2 · 流量上传页面：拖拽上传与 CSV 字段说明</sub></p>

### 3. 📈 流量数据分析：多维可视化

提供 Top 5 源 IP、Top 5 目的端口柱状图，攻击类型流量随时间变化的折线图，以及支持按攻击类型筛选、分页浏览的流量记录列表。图表基于 ECharts 渲染，交互友好。

<p align="center">
  <img src="docs/screenshots/analysis.png" alt="流量数据分析" width="92%">
</p>
<p align="center"><sub>图 3 · 数据分析：关键维度图表与趋势分析</sub></p>

<p align="center">
  <img src="docs/screenshots/analysis-records.png" alt="流量记录列表" width="92%">
</p>
<p align="center"><sub>图 4 · 流量记录列表：类型、风险等级、置信度一目了然</sub></p>

### 4. 🛡️ 防御建议：从发现到处置

针对每类攻击内置专业防御方案，分为「临时处置」与「长期加固」两栏，可导出 TXT 报告便于存档和分享。

<p align="center">
  <img src="docs/screenshots/defense.png" alt="防御建议中心" width="92%">
</p>
<p align="center"><sub>图 5 · 防御建议中心：按攻击类型给出分层处置方案</sub></p>

### 5. ⚙️ 自定义规则配置：把经验写成规则

支持配置 IP 黑名单、IP 白名单、端口封禁、协议封禁与流量限制五类规则，可设置优先级、启用/停用、在线测试，并支持规则的 JSON 导入与导出。

<p align="center">
  <img src="docs/screenshots/rules.png" alt="自定义规则配置" width="92%">
</p>
<p align="center"><sub>图 6 · 规则配置：五类安全策略与已配置规则列表</sub></p>

### 6. 🤖 模型训练：网页里完成一次完整训练

一键使用内置示例数据训练模型，自动对比随机森林、支持向量机、决策树，通过网格搜索和 5 折交叉验证选出最优模型，保存训练日志与模型文件，后续分类直接复用。

<p align="center">
  <img src="docs/screenshots/training.png" alt="模型训练中心" width="92%">
</p>
<p align="center"><sub>图 7 · 模型训练中心：训练入口、历史指标与算法说明</sub></p>

---

## 🖥️ 界面预览

系统顶部导航串联全部模块，各页面风格统一，权限标识清晰：

<p align="center">
  <img src="docs/screenshots/modules.png" alt="功能模块导航" width="92%">
</p>
<p align="center"><sub>图 8 · 功能模块导航：六大模块总览</sub></p>

---

## 🚀 快速开始

### 环境要求

- Python 3.8 或更高版本（推荐 3.10+）
- Windows / Linux / macOS 均可运行
- 浏览器：Chrome / Edge / Firefox 等现代浏览器

### 1. 安装依赖

```bash
git clone <你的仓库地址>.git
cd 恶意流量分类系统_完整版

pip install -r requirements.txt
```

若下载较慢，可使用国内镜像源：

```bash
pip install -r requirements.txt -i https://pypi.tuna.tsinghua.edu.cn/simple
```

### 2. 初始化数据库

```bash
python init_database.py
```

### 3. 启动系统

```bash
python app.py
```

### 4. 访问系统

浏览器打开：<http://127.0.0.1:5000>

首次使用建议：进入首页点击 **「加载示例数据」**，再到「数据分析」查看图表；如果需要重新训练模型，前往「模型训练」点击 **「开始训练模型」**。

> 如果 5000 端口被占用，修改 `app.py` 最后一行的 `port=5000` 为其他端口即可。

---

## 🧠 技术栈

| 层次 | 技术 |
|------|------|
| Web 框架 | Flask 3.x / Jinja2 |
| 数据处理 | pandas、numpy |
| 机器学习 | scikit-learn（Random Forest、SVM、Decision Tree） |
| 模型优化 | GridSearchCV 网格搜索、5 折交叉验证 |
| 可视化 | ECharts（前端图表） |
| 数据库 | SQLite（本地文件 `data/traffic.db`） |
| 前端 | HTML5 + CSS3 + JavaScript |
| 模型持久化 | joblib（`.pkl`） |

---

## 🗂️ 项目结构

```text
恶意流量分类系统_完整版/
├── app.py                      # Flask 主应用与全部 API 路由
├── config.py                   # 全局配置：路径、模型、攻击类型、规则
├── init_database.py            # 数据库初始化脚本
├── requirements.txt            # Python 依赖清单
├── README.md                   # 项目说明
│
├── utils/                      # 核心工具模块
│   ├── data_processor.py       # 数据加载、清洗、特征工程
│   ├── model_trainer.py        # 模型训练、评估、保存与预测
│   ├── database.py             # SQLite 读写、规则测试、统计
│   └── defense_advisor.py      # 图表数据与报告生成
│
├── templates/                  # 页面模板
│   ├── base.html               # 公共布局与导航
│   ├── index.html              # 仪表盘
│   ├── upload.html             # 上传分析
│   ├── analysis.html           # 数据分析
│   ├── defense.html            # 防御建议
│   ├── rules.html              # 规则配置
│   └── training.html           # 模型训练
│
├── static/css/style.css        # 全局样式
├── data/                       # SQLite 数据库、示例数据、导出报告
├── trained_models/             # 训练好的模型文件
├── uploads/                    # 用户上传的 CSV 文件
└── docs/screenshots/           # README 使用的界面截图
```

---

## 📄 数据格式

上传的 CSV 需要包含以下字段（列名保持一致）：

```csv
src_ip,dst_ip,src_port,dst_port,protocol,packet_length,packet_count,duration
192.168.1.100,10.0.0.1,54321,80,TCP,1500,10,5.5
```

| 字段名 | 类型 | 说明 |
|--------|------|------|
| `src_ip` | 字符串 | 源 IP 地址 |
| `dst_ip` | 字符串 | 目的 IP 地址 |
| `src_port` | 整数 | 源端口 |
| `dst_port` | 整数 | 目的端口 |
| `protocol` | 字符串 | 协议类型，如 TCP / UDP / HTTP |
| `packet_length` | 整数 | 数据包长度（字节） |
| `packet_count` | 整数 | 连接中的数据包数量 |
| `duration` | 浮点数 | 连接时长（秒） |

系统还会在特征工程中派生传输速率、平均包长、包长度标准差、包传输频率等特征，用于提升分类效果。

---

## 🎯 支持的流量类型

| 类型 | 风险等级 | 说明 |
|------|----------|------|
| 正常流量 | 低 | 常规网络通信 |
| DDoS 攻击 | 高 | 分布式拒绝服务攻击 |
| 端口扫描 | 中 | 端口探测与服务枚举 |
| 暴力破解 | 高 | 针对登录凭据的暴力尝试 |
| SQL 注入 | 高 | 针对数据库的注入攻击 |
| 爬虫 | 低 | 高频自动化访问行为 |
| XSS 攻击 | 中 | 跨站脚本攻击 |
| 恶意软件 | 高 | 恶意程序通信流量 |

---

## ❓ 常见问题

<details>
<summary><b>Q：启动时报 <code>ModuleNotFoundError</code> 怎么办？</b></summary>

执行 `pip install -r requirements.txt` 安装全部依赖。若仍然报错，确认终端使用的 Python 与安装依赖的 Python 是同一个环境。
</details>

<details>
<summary><b>Q：没有训练模型可以直接上传分析吗？</b></summary>

可以。项目已附带 `trained_models/traffic_classifier.pkl`；即使模型文件缺失，系统也会退回到内置的规则分类逻辑，保证流程可用。
</details>

<details>
<summary><b>Q：模型训练需要多久？</b></summary>

网格搜索会遍历多组超参数，数据量较大时耗时较长。可先用示例数据快速体验，或适当缩小参数搜索范围。
</details>

<details>
<summary><b>Q：上传的文件有大小限制吗？</b></summary>

单文件最大 50MB，仅支持 CSV 格式。建议单次上传不要过大，以免浏览器等待时间过长。
</details>

<details>
<summary><b>Q：数据库出错了怎么恢复？</b></summary>

删除 `data/traffic.db` 后重新执行 `python init_database.py` 即可重建空数据库。
</details>

---

## ⚠️ 说明

本项目用于课程学习、毕业设计与安全分析演示。内置训练数据为程序生成的示例数据，分类结果和防御建议仅供学习参考，请勿直接作为生产环境的安全决策依据。

## 📄 许可证

本项目采用 [MIT License](LICENSE) 开源。

---

<div align="center">

⭐ 如果这个项目对你有帮助，欢迎点个 Star！

</div>
