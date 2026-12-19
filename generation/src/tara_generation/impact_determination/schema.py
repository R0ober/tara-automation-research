"""Pydantic schema for Stage 4 risk treatment, goals, and requirements."""

from pydantic import BaseModel, Field


class CybersecurityGoal(BaseModel):
    goal_id: str = Field(description="Unique goal identifier, e.g., CG-BRK-01")
    description: str = Field(description="High-level cybersecurity goal description")


class CybersecurityRequirement(BaseModel):
    requirement_id: str = Field(description="Unique requirement identifier, e.g., CSR-BRK-01.1")
    target_component: str = Field(description="Target component ID from item definition, e.g., COMP-TCU")
    description: str = Field(description="Detailed technical requirement description")


class MitigationAnswer(BaseModel):
    risk_treatment_option: str = Field(description="Treatment option: Reduce, Avoid, Share, or Retain")
    treatment_rationale: str = Field(description="Justification for the chosen risk treatment option")
    cybersecurity_goals: list[CybersecurityGoal] = Field(description="Proposed cybersecurity goals")
    cybersecurity_requirements: list[CybersecurityRequirement] = Field(description="Proposed technical requirements")