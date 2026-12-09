"""判分点等价写法（英文术语 -> 常见中文译名）。

语料是英文原文，而被测系统用中文作答，模型经常把 ATT&CK 缓解措施/战术名译成中文。
严格字面匹配会把这类「正确但翻译过」的答案误判为未命中，因此对这类判分点补充可接受的中文别名。
别名只放宽「同义译名」，不放宽语义。
"""

from __future__ import annotations

ALIASES: dict[str, list[str]] = {
    # ATT&CK 缓解措施
    "Behavior Prevention on Endpoint": ["端点行为防护", "终端行为防护", "端点上的行为防护"],
    "Privileged Account Management": ["特权账户管理", "特权账号管理"],
    "Restrict File and Directory Permissions": ["限制文件和目录权限", "限制文件与目录权限"],
    "Execution Prevention": ["执行预防", "执行防护", "阻止执行"],
    "Code Signing": ["代码签名"],
    "Credential Access Protection": ["凭据访问保护", "凭证访问保护"],
    "Data Backup": ["数据备份"],
    "Filter Network Traffic": ["过滤网络流量", "网络流量过滤"],
    "Multi-factor Authentication": ["多因素认证", "多因子认证", "双因素认证", "MFA", "多因素身份验证", "多因子身份验证"],
    "Network Segmentation": ["网络分段", "网络隔离"],
    "Operating System Configuration": ["操作系统配置"],
    "Update Software": ["更新软件", "软件更新"],
    "User Account Control": ["用户账户控制", "用户账号控制"],
    "User Account Management": ["用户账户管理", "用户账号管理"],
    "User Training": ["用户培训", "用户训练"],
    "Vulnerability Scanning": ["漏洞扫描"],
    "Audit": ["审计"],
    "Password Policies": ["密码策略", "口令策略"],
    "Account Use Policies": ["账户使用策略", "账号使用策略"],
    "Antivirus/Antimalware": ["防病毒/反恶意软件", "杀毒软件", "反病毒软件"],
    "Disable or Remove Feature or Program": ["禁用或移除功能或程序"],
    "Limit Access to Resource Over Network": ["限制通过网络访问资源"],
    "Limit Software Installation": ["限制软件安装"],
    "Application Developer Guidance": ["应用开发者指南", "应用开发指导"],
    "Software Configuration": ["软件配置"],
    "Network Intrusion Prevention": ["网络入侵防护", "网络入侵防御"],
    "Restrict Web-Based Content": ["限制基于 Web 的内容"],
    # ATT&CK 战术 / 技术名
    "credential-access (TA0006)": ["凭据访问 (TA0006)", "凭据获取 (TA0006)"],
    "impact (TA0040)": ["影响 (TA0040)"],
    "stealth, execution (TA0002)": ["隐匿、执行 (TA0002)", "隐蔽、执行 (TA0002)"],
    "stealth, privilege-escalation (TA0004)": [
        "隐匿、权限提升 (TA0004)",
        "隐蔽、权限提升 (TA0004)",
    ],
    "Process Injection": ["进程注入"],
    # 「鱼叉邮件」是 Spear Phishing 的常见中文简称（鱼叉式钓鱼邮件）；
    # 「定向钓鱼」是同一概念的标准意译，与群发钓鱼相对。
    "Spear Phishing": ["鱼叉式钓鱼", "鱼叉钓鱼", "鱼叉邮件", "定向钓鱼"],
    "Subdomain hijacking": ["子域劫持", "子域名劫持"],
    # 只保留标准译名「用户执行」。曾加过「用户打开/执行」等 4 个变体，
    # T2 审计判定为过拟合：它们逐字来自 q049 那一条答案的措辞，不是术语的
    # 标准叫法，换个模型写「需诱使受害者打开附件」就又不命中。
    # 若认为该判分点应接受动作描述，正确做法是把 golden 的 value 改写成
    # 语义事实（如「依赖用户执行」），而不是往别名表里追答案。
    "User Execution": ["用户执行"],
    "privilege escalation": ["权限提升"],
    # 供应链环节译名（T1195 英文 "source code repositories" 的两种常见中译）
    "源码仓库": ["源代码仓库"],
    "hard-coded credentials": ["硬编码凭据", "硬编码凭证"],
    "absolute path traversal": ["绝对路径遍历", "绝对路径穿越"],
    "relative path traversal": ["相对路径遍历", "相对路径穿越"],
    # 长句 / 处置要求
    "Apply mitigations in accordance with vendor instructions": [
        "按厂商指引采取缓解措施",
        "按照厂商说明采取缓解措施",
        "按厂商说明应用缓解措施",
        "按照厂商说明应用缓解措施",
        "按厂商说明应用缓解",
        "按照厂商指引应用缓解措施",
    ],
    "rotating affected credentials and secrets": [
        "轮换受影响的凭据和密钥",
        "轮换受影响的凭证和密钥",
        "轮换受影响凭据和密钥",
        "轮换受影响凭证和密钥",
    ],
    "disable external entity expansion": ["禁用外部实体扩展", "禁用外部实体展开"],
    "use library calls rather than external processes": [
        "使用库调用而非外部进程",
        "使用库调用而不是外部进程",
        "使用库调用替代外部进程",
    ],
    "provably large secret space": ["可证明足够大的秘密空间", "足够大的秘密空间"],
    "Uniformly throttle all requests": ["统一限流所有请求", "对所有请求统一限流", "对所有请求统一限速", "统一限速所有请求", "对所有请求统一速率限制"],
    "Validate software updates before installing": ["安装前校验软件更新", "安装前验证软件更新"],
    "Do not follow any links that you receive within your e-mails": [
        "不要点击邮件中的链接",
        "不要点击邮件里的链接",
    ],
    # 版本范围 / 布尔字段 / 严重级别 / 抽象层级 / KEV 勒索标注
    "12.1.0.0 through 12.1.1.2": ["12.1.0.0 至 12.1.1.2", "12.1.0.0 到 12.1.1.2"],
    # 「严重」不可用作别名：它是 CVSS 字段名「严重级别」的前两个字，而几乎每篇
    # 答案都会写「严重级别」。T2 审计实测它把 q023/q053/q055 的**拒答句**判成命中
    # （q023 整篇只有「无法给出其 CVSS 基础评分和严重级别」却拿了 50% 分）。
    # 「已知」同理：是安全术语「已知良好」(known-good) 的前缀，会把
    # 「采用已知良好的输入验证策略」误判成勒索软件利用状态 Known。
    # 两个 2 字别名均已移除，只保留不会与字段名/其他术语共现的说法。
    "Known": ["已确认"],
    "Unknown": ["未知", "未确认"],
    "CRITICAL": ["危急"],
    "HIGH": ["高危"],
    "Base": ["基础"],
    "Class": ["类级别", "类（Class）"],
    "Compound": ["复合"],
    "Meta": ["元级别"],
    "Standard": ["标准"],
    "Detailed": ["详细"],
}


def aliases_for(value: str) -> list[str] | None:
    return ALIASES.get(str(value or "").strip())
