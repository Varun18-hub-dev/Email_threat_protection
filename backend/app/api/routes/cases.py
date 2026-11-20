from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from typing import List, Optional

from app.core.database import get_db
from app.models.case import Case
from app.models.audit_log import AuditLog
from app.schemas.schemas import CaseResponse, CaseUpdate

router = APIRouter()

@router.get("/", response_model=List[CaseResponse])
def list_cases(status: Optional[str] = None, severity: Optional[str] = None, db: Session = Depends(get_db)):
    query = db.query(Case)
    if status and status != "all":
        query = query.filter(Case.status == status.lower())
    if severity and severity != "all":
        query = query.filter(Case.severity == severity.lower())
    return query.order_by(Case.created_at.desc()).all()

@router.get("/{case_id}", response_model=CaseResponse)
def get_case(case_id: int, db: Session = Depends(get_db)):
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    return case

@router.patch("/{case_id}", response_model=CaseResponse)
def update_case(case_id: int, update_data: CaseUpdate, db: Session = Depends(get_db)):
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    if update_data.status:
        case.status = update_data.status
    if update_data.analyst_notes is not None:
        case.analyst_notes = update_data.analyst_notes
    if update_data.assigned_to is not None:
        case.assigned_to = update_data.assigned_to

    audit = AuditLog(
        actor="analyst",
        action="update_case",
        target_type="case",
        target_id=str(case.id),
        details_json={"status": case.status, "assigned_to": case.assigned_to}
    )
    db.add(audit)
    db.commit()
    db.refresh(case)
    return case
