
import os
from pathlib import Path
from datetime import datetime, timedelta, timezone

import jwt
import networkx as nx

from fastapi import FastAPI, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

from pydantic import BaseModel, Field, field_validator
from pwdlib import PasswordHash

from sqlalchemy import (
    create_engine,
    String,
    Boolean,
    DateTime,
    select,
    func
)
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    mapped_column,
    sessionmaker,
    Session
)


# =========================================================
# CONFIGURATION
# =========================================================

BASE_DIR = Path(__file__).resolve().parent

DATABASE_URL = f"sqlite:///{BASE_DIR / 'phantom_trace.db'}"

SECRET_KEY = os.getenv(
    "PHANTOM_SECRET_KEY",
    "development-only-secret-change-before-deployment"
)

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

password_hasher = PasswordHash.recommended()
security = HTTPBearer(auto_error=False)


# =========================================================
# DATABASE
# =========================================================

class Base(DeclarativeBase):
    pass


engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False}
)

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False
)


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(
        primary_key=True,
        index=True
    )

    email: Mapped[str] = mapped_column(
        String(255),
        unique=True,
        index=True,
        nullable=False
    )

    full_name: Mapped[str] = mapped_column(
        String(120),
        nullable=False
    )

    hashed_password: Mapped[str] = mapped_column(
        String(255),
        nullable=False
    )

    role: Mapped[str] = mapped_column(
        String(30),
        default="analyst",
        nullable=False
    )

    is_active: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        nullable=False
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )


Base.metadata.create_all(bind=engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# =========================================================
# APPLICATION
# =========================================================

app = FastAPI(
    title="PHANTOM//TRACE API",
    description="Cybersecurity Threat Intelligence Platform",
    version="3.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://localhost:5173"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# =========================================================
# AUTHENTICATION MODELS
# =========================================================

class RegisterRequest(BaseModel):
    full_name: str = Field(min_length=2, max_length=120)
    email: str = Field(min_length=5, max_length=255)
    password: str = Field(min_length=10, max_length=128)

    @field_validator("full_name")
    @classmethod
    def validate_name(cls, value):
        value = value.strip()
        if not value:
            raise ValueError("Full name is required.")
        return value

    @field_validator("email")
    @classmethod
    def validate_email(cls, value):
        value = value.strip().lower()
        if (
            "@" not in value
            or "." not in value.split("@")[-1]
            or " " in value
        ):
            raise ValueError("Enter a valid email address.")
        return value


class LoginRequest(BaseModel):
    email: str
    password: str


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str = Field(min_length=10, max_length=128)


# =========================================================
# AUTHENTICATION FUNCTIONS
# =========================================================

def create_access_token(user_id: int):
    expiration = datetime.now(timezone.utc) + timedelta(
        minutes=ACCESS_TOKEN_EXPIRE_MINUTES
    )

    payload = {
        "sub": str(user_id),
        "exp": expiration
    }

    return jwt.encode(
        payload,
        SECRET_KEY,
        algorithm=ALGORITHM
    )


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db)
):
    if credentials is None:
        raise HTTPException(
            status_code=401,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"}
        )

    try:
        payload = jwt.decode(
            credentials.credentials,
            SECRET_KEY,
            algorithms=[ALGORITHM]
        )
        user_id = int(payload.get("sub"))

    except (jwt.InvalidTokenError, TypeError, ValueError):
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired access token."
        )

    user = db.get(User, user_id)

    if user is None or not user.is_active:
        raise HTTPException(
            status_code=401,
            detail="User account is unavailable."
        )

    return user


def require_admin(
    current_user: User = Depends(get_current_user)
):
    if current_user.role != "admin":
        raise HTTPException(
            status_code=403,
            detail="Administrator access required."
        )
    return current_user


def user_response(user: User):
    return {
        "id": user.id,
        "full_name": user.full_name,
        "email": user.email,
        "role": user.role,
        "is_active": user.is_active,
        "created_at": user.created_at.isoformat()
    }


# =========================================================
# REGISTRATION
# =========================================================

@app.post("/auth/register", status_code=201)
def register(
    data: RegisterRequest,
    db: Session = Depends(get_db)
):
    existing_user = db.scalar(
        select(User).where(User.email == data.email)
    )

    if existing_user:
        raise HTTPException(
            status_code=409,
            detail="An account with this email already exists."
        )

    user_count = db.scalar(
        select(func.count()).select_from(User)
    )

    # Local prototype bootstrap only.
    # The first account becomes admin.
    assigned_role = "admin" if user_count == 0 else "analyst"

    user = User(
        full_name=data.full_name,
        email=data.email,
        hashed_password=password_hasher.hash(data.password),
        role=assigned_role
    )

    db.add(user)
    db.commit()
    db.refresh(user)

    token = create_access_token(user.id)

    return {
        "message": "Account created successfully.",
        "access_token": token,
        "token_type": "bearer",
        "user": user_response(user)
    }


# =========================================================
# LOGIN
# =========================================================

@app.post("/auth/login")
def login(
    data: LoginRequest,
    db: Session = Depends(get_db)
):
    email = data.email.strip().lower()

    user = db.scalar(
        select(User).where(User.email == email)
    )

    if (
        user is None
        or not password_hasher.verify(
            data.password,
            user.hashed_password
        )
    ):
        raise HTTPException(
            status_code=401,
            detail="Incorrect email or password."
        )

    if not user.is_active:
        raise HTTPException(
            status_code=403,
            detail="This account has been disabled."
        )

    token = create_access_token(user.id)

    return {
        "message": "Login successful.",
        "access_token": token,
        "token_type": "bearer",
        "user": user_response(user)
    }


# =========================================================
# CURRENT USER
# =========================================================

@app.get("/auth/me")
def get_profile(
    current_user: User = Depends(get_current_user)
):
    return user_response(current_user)


# =========================================================
# CHANGE PASSWORD
# =========================================================

@app.post("/auth/change-password")
def change_password(
    data: ChangePasswordRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if not password_hasher.verify(
        data.current_password,
        current_user.hashed_password
    ):
        raise HTTPException(
            status_code=400,
            detail="Current password is incorrect."
        )

    current_user.hashed_password = password_hasher.hash(
        data.new_password
    )

    db.commit()

    return {
        "message": "Password changed successfully."
    }


# =========================================================
# ADMINISTRATOR ENDPOINTS
# =========================================================

@app.get("/admin/users")
def list_users(
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    users = db.scalars(
        select(User).order_by(User.id)
    ).all()

    return {
        "total_users": len(users),
        "users": [user_response(user) for user in users]
    }


# =========================================================
# NETWORK DATA MODELS
# =========================================================

class Node(BaseModel):
    id: str
    type: str = "unknown"


class Edge(BaseModel):
    source: str
    target: str
    relationship: str = "connected"


class GraphRequest(BaseModel):
    nodes: list[Node]
    edges: list[Edge]


# =========================================================
# GRAPH BUILDER
# =========================================================

def build_graph(data: GraphRequest):
    graph = nx.Graph()

    known_nodes = {node.id for node in data.nodes}

    if len(known_nodes) != len(data.nodes):
        raise HTTPException(
            status_code=400,
            detail="Duplicate node IDs are not allowed."
        )

    for node in data.nodes:
        graph.add_node(node.id, type=node.type)

    for edge in data.edges:
        if edge.source not in known_nodes or edge.target not in known_nodes:
            raise HTTPException(
                status_code=400,
                detail=f"Relationship references an unknown node: "
                       f"{edge.source} -> {edge.target}"
            )

        if edge.source == edge.target:
            raise HTTPException(
                status_code=400,
                detail="Self-referencing relationships are not allowed."
            )

        graph.add_edge(
            edge.source,
            edge.target,
            relationship=edge.relationship
        )

    return graph


# =========================================================
# DETECTION RULES
# =========================================================

SUSPICIOUS_TERMS = [
    "suspicious",
    "malicious",
    "flagged",
    "unauthorized",
    "anomalous",
    "compromised"
]


def is_suspicious(relationship):
    relationship = str(relationship).lower()

    return any(
        term in relationship
        for term in SUSPICIOUS_TERMS
    )


# =========================================================
# RISK SCORING ENGINE
# =========================================================

def calculate_risk(graph):
    centrality = nx.betweenness_centrality(graph)
    results = []

    for node_id in graph.nodes:
        connections = graph.degree(node_id)

        connectivity_score = min(connections * 7.5, 30)
        centrality_score = min(centrality[node_id] * 30, 30)

        suspicious_edges = [
            edge_data
            for _, _, edge_data in graph.edges(node_id, data=True)
            if is_suspicious(edge_data.get("relationship", ""))
        ]

        suspicious_count = len(suspicious_edges)
        suspicious_score = min(suspicious_count * 20, 40)

        risk_score = min(
            round(
                connectivity_score
                + centrality_score
                + suspicious_score
            ),
            100
        )

        if risk_score >= 75:
            risk_level = "CRITICAL"
        elif risk_score >= 50:
            risk_level = "HIGH"
        elif risk_score >= 25:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        risk_factors = []

        if connections >= 3:
            risk_factors.append({
                "factor": "High network connectivity",
                "evidence": f"Entity has {connections} connections.",
                "score_contribution": round(connectivity_score)
            })

        if centrality[node_id] > 0:
            risk_factors.append({
                "factor": "Network centrality",
                "evidence": (
                    "Entity occupies a connecting position "
                    "in the network."
                ),
                "score_contribution": round(centrality_score)
            })

        if suspicious_count > 0:
            risk_factors.append({
                "factor": "Suspicious relationships",
                "evidence": (
                    f"{suspicious_count} suspicious or flagged "
                    "relationship(s) detected."
                ),
                "score_contribution": round(suspicious_score)
            })

        results.append({
            "id": node_id,
            "type": graph.nodes[node_id]["type"],
            "connections": connections,
            "betweenness_centrality": round(centrality[node_id], 4),
            "risk_score": risk_score,
            "risk_level": risk_level,
            "risk_factors": risk_factors
        })

    return results


# =========================================================
# ALERT GENERATION ENGINE
# =========================================================

def generate_alerts(graph, risk_results):
    risk_map = {
        item["id"]: item
        for item in risk_results
    }

    alerts = []

    for source, target, edge_data in graph.edges(data=True):
        relationship = edge_data.get("relationship", "connected")

        if is_suspicious(relationship):
            source_risk = risk_map[source]
            target_risk = risk_map[target]

            highest_score = max(
                source_risk["risk_score"],
                target_risk["risk_score"]
            )

            if highest_score >= 75:
                severity = "CRITICAL"
            elif highest_score >= 50:
                severity = "HIGH"
            elif highest_score >= 25:
                severity = "MEDIUM"
            else:
                severity = "LOW"

            alerts.append({
                "alert_id": f"REL-{len(alerts) + 1:03d}",
                "category": "Suspicious relationship",
                "severity": severity,
                "title": "Suspicious network relationship",
                "source": source,
                "target": target,
                "relationship": relationship,
                "evidence": (
                    f"The relationship between {source} and "
                    f"{target} is labelled '{relationship}'."
                ),
                "recommendation": (
                    "Review the relationship, verify its origin, "
                    "and check relevant access and activity logs."
                ),
                "status": "REQUIRES_REVIEW"
            })

    for item in risk_results:
        if item["connections"] >= 3:
            alerts.append({
                "alert_id": f"NET-{len(alerts) + 1:03d}",
                "category": "Network connectivity",
                "severity": item["risk_level"],
                "title": "Highly connected network entity",
                "source": item["id"],
                "target": None,
                "relationship": None,
                "evidence": (
                    f"{item['id']} has {item['connections']} "
                    "connections in the analyzed graph."
                ),
                "recommendation": (
                    "Review the entity's connections and determine "
                    "whether its network activity is expected."
                ),
                "status": "REQUIRES_REVIEW"
            })

    return alerts


# =========================================================
# HOME ENDPOINT
# =========================================================

@app.get("/")
def home():
    return {
        "project": "PHANTOM//TRACE",
        "status": "Backend running",
        "version": "3.0.0"
    }


# =========================================================
# HEALTH CHECK
# =========================================================

@app.get("/health")
def health():
    return {
        "status": "healthy",
        "service": "phantom-trace-backend",
        "version": "3.0.0"
    }


# =========================================================
# NETWORK GRAPH ANALYSIS
# =========================================================

@app.post("/analyze-graph")
def analyze_graph(data: GraphRequest):
    graph = build_graph(data)
    centrality = nx.betweenness_centrality(graph)

    results = []

    for node_id in graph.nodes:
        connections = graph.degree(node_id)

        results.append({
            "id": node_id,
            "type": graph.nodes[node_id]["type"],
            "connections": connections,
            "betweenness_centrality": round(
                centrality[node_id], 4
            ),
            "indicator": (
                "high_connectivity"
                if connections >= 3
                else "normal"
            )
        })

    return {
        "project": "PHANTOM//TRACE",
        "analysis_status": "completed",
        "total_nodes": graph.number_of_nodes(),
        "total_relationships": graph.number_of_edges(),
        "results": results
    }


# =========================================================
# RISK SCORE ENDPOINT
# =========================================================

@app.post("/risk-score")
def risk_score(data: GraphRequest):
    graph = build_graph(data)

    results = calculate_risk(graph)
    alerts = generate_alerts(graph, results)

    return {
        "project": "PHANTOM//TRACE",
        "analysis_status": "completed",
        "scoring_model": "explainable_heuristic_v2",
        "total_entities": graph.number_of_nodes(),
        "total_relationships": graph.number_of_edges(),
        "total_alerts": len(alerts),
        "results": results,
        "alerts": alerts,
        "notice": (
            "Risk scores are prototype heuristic scores, "
            "not probabilities or confirmed threat detections. "
            "Alerts require human verification."
        )
    }


# =========================================================
# DEDICATED ALERT ENDPOINT
# =========================================================

@app.post("/alerts")
def get_alerts(data: GraphRequest):
    graph = build_graph(data)

    results = calculate_risk(graph)
    alerts = generate_alerts(graph, results)

    return {
        "project": "PHANTOM//TRACE",
        "analysis_status": "completed",
        "total_alerts": len(alerts),
        "alerts": alerts
    }
