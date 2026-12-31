"""The cobot contract is distinct from a confirmed HTTP vulnerability."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictFloat, StrictInt, StrictStr, model_validator

from policyguard_engine.type_aliases import JsonDict

TaskStatus = Literal["PENDING", "RUNNING", "SUCCESS", "FAILED", "CANCELED"]
NonEmpty = Annotated[StrictStr, Field(min_length=1)]


class Defect(BaseModel):
    model_config = ConfigDict(extra="allow", strict=True)

    defectId: NonEmpty
    filePath: NonEmpty
    lineNum: Annotated[StrictInt, Field(ge=1)]
    ruleName: NonEmpty
    projectId: StrictStr | None = None
    projectName: StrictStr | None = None
    engineDefectId: StrictStr | None = None
    defectResultId: StrictStr | None = None
    firstDetectedVersion: StrictInt | None = None
    ruleId: StrictStr | None = None
    ruleSetName: StrictStr | None = None
    language: StrictStr | None = None
    languageName: StrictStr | None = None
    level: Annotated[StrictInt, Field(ge=1, le=7)] | None = None
    levelName: StrictStr | None = None
    category: StrictInt | None = None
    categoryName: StrictStr | None = None
    status: StrictInt | None = None
    statusName: StrictStr | None = None
    behavior: StrictInt | None = None
    behaviorName: StrictStr | None = None
    fileName: StrictStr | None = None
    descript: StrictStr | None = None
    first: StrictBool | None = None
    tag: list[StrictStr] | None = None
    key: StrictStr | None = None
    cweId: StrictStr | None = None
    cvssScore: StrictFloat | StrictInt | None = None
    commitId: StrictStr | None = None
    author: JsonDict | None = None
    principal: JsonDict | None = None
    createTime: StrictStr | None = None
    troubleCode: StrictStr | None = None
    troubleCodeExplanation: StrictStr | None = None
    aiAnalyzed: StrictBool | None = None
    aiNewlyFound: StrictBool | None = None
    errorPruningIsFp: StrictBool | None = None
    aiDescription: StrictStr | None = None
    aiFixSuggestion: StrictStr | None = None
    defectCategory: StrictStr | None = None
    defectSubCategory: StrictStr | None = None

    @model_validator(mode="after")
    def validate_supplied_values(self) -> "Defect":
        for name in ("defectId", "filePath", "ruleName"):
            if not getattr(self, name).strip():
                raise ValueError(f"{name} must not be blank")
        nonnullable = {"projectId", "projectName", "engineDefectId", "ruleId", "language", "languageName",
                       "level", "levelName", "category", "categoryName", "status", "statusName",
                       "behavior", "behaviorName", "fileName", "descript", "tag"}
        if any(getattr(self, name) is None for name in nonnullable & self.model_fields_set):
            raise ValueError("a non-nullable field was null")
        return self


class ExactResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")


class UploadResponse(ExactResponse):
    projectId: str


class CreateTaskResponse(ExactResponse):
    taskId: str
    status: Literal["PENDING"] = "PENDING"


class TaskStatusResponse(ExactResponse):
    status: TaskStatus
    message: str
    data: JsonDict

    @model_validator(mode="after")
    def validate_state(self) -> "TaskStatusResponse":
        if self.status != 'SUCCESS' and self.data:
            raise ValueError('unfinished, failed and canceled tasks must have empty data')
        if self.status != 'FAILED' and self.message:
            raise ValueError('only failures have a message')
        return self


class TaskProgress(ExactResponse):
    stage: str
    stageLabel: str
    step: Annotated[StrictInt, Field(ge=0)]
    totalSteps: Annotated[StrictInt, Field(ge=1)]
    percent: Annotated[StrictInt, Field(ge=0, le=100)]
    detail: str
    startedAt: StrictStr | None = None
    updatedAt: StrictStr
    finishedAt: StrictStr | None = None
    queuePosition: Annotated[StrictInt, Field(ge=1)] | None = None
    elapsedSeconds: float | None = None


class TaskProgressResponse(ExactResponse):
    taskId: str
    status: TaskStatus
    progress: TaskProgress


class ProjectProgressResponse(ExactResponse):
    projectId: str
    total: int
    completed: int
    percent: Annotated[StrictInt, Field(ge=0, le=100)]
    succeeded: int
    template: int
    configuration: int
    failed: int
    canceled: int
    pending: int
    running: int
    updatedAt: StrictStr


class CancelResponse(ExactResponse):
    taskId: str
    status: Literal["CANCELED"] = "CANCELED"


class ErrorResponse(ExactResponse):
    message: str


class TaskStateError(ErrorResponse):
    status: TaskStatus


class IntegrationError(Exception):
    def __init__(self, http_status: int, message: str, status: str | None = None):
        self.http_status = http_status
        self.message = message
        self.status = status
        super().__init__(message)
