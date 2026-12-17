# 代码说明

具体位置：App.java:5；候选漏洞类型：path_traversal
数据流与原因：A request-controlled relative path reaches the NIO file read API.
此说明只列举已知候选，不表示代码中不存在其他漏洞。
