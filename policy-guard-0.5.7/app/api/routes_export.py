from urllib.parse import quote

from fastapi import APIRouter, Response

from app.api.schemas import GenerateRequest
from app.core.generator import generate_policy
from app.core.validator import validate_policy
from app.exporters.docx import build_docx_report
from app.renderers import SUPPORTED_RENDERERS, render_policy

router = APIRouter(prefix="/api/v1", tags=["policies"])

_DOCX_MEDIA_TYPE = (
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
)


@router.post("/policies/export")
def export_docx(req: GenerateRequest) -> Response:
    """生成策略建议与校验结果并导出为 Word 文档"""
    policy = generate_policy(req.vuln)
    validation = validate_policy(policy, req.vuln, req.existing_rules)
    targets = list(SUPPORTED_RENDERERS) if "all" in req.targets else req.targets
    rendered = {t: render_policy(policy, t) for t in targets}
    content = build_docx_report(req.vuln, policy, validation, rendered)
    filename = f"POL-{req.vuln.vuln_id}-防护策略与校验报告.docx"
    disposition = (
        f'attachment; filename="report.docx"; '
        f"filename*=UTF-8''{quote(filename)}"
    )
    return Response(
        content=content,
        media_type=_DOCX_MEDIA_TYPE,
        headers={"Content-Disposition": disposition},
    )
