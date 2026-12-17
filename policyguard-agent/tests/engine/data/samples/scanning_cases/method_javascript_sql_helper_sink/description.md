# 代码说明

具体位置：app.js:2；候选漏洞类型：sql_injection
数据流与原因：A local wrapper executes its SQL parameter after request data crosses the call boundary.
此说明只列举已知候选，不表示代码中不存在其他漏洞。
