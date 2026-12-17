# 部署镜像与部署制品扫描

日期：2026-12-13  
工具：Syft 1.57.2、cdxgen 12.9.3、Docker Desktop 29.8.0

## 已完成（14 组）

| 组 ID | 仓库 | 来源 | 版本 | 质量 |
| --- | --- | --- | --- | --- |
| PG-030 | dataease/dataease | 阿里云 DataEase 镜像 v2.3.0 | 2.3.0 | image-scan |
| PG-033 | dogtagpki/pki | Quay dogtagpki/pki-ca:11.4（含 11.4.3） | 11.4.3 | image-scan |
| PG-045 | geotools/geotools | OSGeo GeoServer 2.26.0（GeoTools 32.0） | 32.0 | image-scan |
| PG-056 | jenkinsci/jenkins | Jenkins WAR 2.526 | 2.526 | binary-scan |
| PG-057 | jenkinsci/m2release-plugin | m2release HPI 0.16.4 | 0.16.4 | binary-scan |
| PG-059 | jenkinsci/perfecto-plugin | perfecto HPI 1.21（1.20 不可得） | 1.21 | binary-scan |
| PG-102 | traccar/traccar | GitHub v4.3 源码 POM | 4.3 | source-manifest |
| PG-027 | common-workflow-language/cwlviewer | GitHub v1.3.0 源码 POM | 1.3.0 | source-manifest |
| PG-074 | NationalSecurityAgency/emissary | GitHub 6.6.0 源码 POM | 6.6.0 | source-manifest |
| PG-077 | OpenOLAT/OpenOLAT | GitHub OpenOLAT_21.1.0 POM | 21.1.0 | source-manifest |
| PG-106 | umlet/umlet | GitHub 2018-08-05_UMLet_v14.3 POM | 14.3 | source-manifest |
| PG-044 | FusionAuth/fusionauth-samlv2 | GitHub 0.5.4 源码（Savant，无 pom） | 0.5.4 | source-root |
| PG-067 | melisplatform/melis-cms | GitHub 5.0.1 composer.json | 5.0.1 | composer-manifest |
| PG-068 | melisplatform/melis-front | GitHub 5.0.1 composer.json | 5.0.1 | composer-manifest |

- 3 个部署镜像、4 个二进制/源码 manifest、2 个 composer manifest、1 个源码根组件。
- 镜像/制品 SHA256 与 SBOM SHA256 见 `provenance_images.csv`。

## 网络与边界

- Docker Hub 不可达；阿里云、Quay、OSGeo、Jenkins Update Center 可用。
- 镜像是上游公开部署镜像，不是业务实际运行实例。
- source-root / composer-manifest 只保证根坐标和版本，依赖树不完整；不能替代生产资产 SBOM。
- 14 组已全部合并到 `../artifact_reference/`，参考基线 **90/90**。
