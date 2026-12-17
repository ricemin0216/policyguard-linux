# Policy Guard 容器化部署（Linux/AMD64）
#
# 构建: docker build -t policy-guard:0.5.7 .
# 运行: docker compose up -d     （或 docker run -p 27080:27080 -v policy-guard-data:/data policy-guard:0.5.7）
#
# 说明: 镜像内置 Semgrep CE 1.182.1 扫描引擎；数据目录 /data 需挂卷持久化；
#       服务按容器模式绑定 0.0.0.0，仅适合可信内网，登录传输为 HTTP 明文。
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    POLICY_GUARD_DATA_DIR=/data

RUN pip install --no-cache-dir \
        semgrep==1.182.1 \
        "fastapi>=0.115" \
        "uvicorn>=0.30" \
        "pydantic>=2.7" \
        "pyyaml>=6.0" \
        "python-docx>=1.1" \
        "python-multipart>=0.0.20"

WORKDIR /opt/policy-guard
COPY app ./app
COPY rules ./rules
COPY samples ./samples
COPY docs/integration ./docs/integration

# 扫描器按 PATH 兜底查找 semgrep-core（见 app/scanning/scanner.py discover_core）
RUN ln -s "$(python -c 'import semgrep, pathlib; print(pathlib.Path(semgrep.__file__).parent / "bin" / "semgrep-core")')" /usr/local/bin/semgrep-core

EXPOSE 27080
VOLUME /data

CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "27080"]
