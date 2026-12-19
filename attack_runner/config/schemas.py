"""Shared input schemas for configuration files."""

from pydantic import BaseModel, ConfigDict, Field


class StrictInputModel(BaseModel):
    model_config = ConfigDict(
        strict=True,
        extra="forbid",
        allow_inf_nan=False,
    )


class VersionedInputModel(StrictInputModel):
    schema_version: int = Field(ge=1, le=1)
