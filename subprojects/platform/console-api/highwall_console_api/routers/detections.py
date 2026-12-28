"""Composition root for detection and campaign routes."""

from __future__ import annotations

from fastapi import APIRouter

from .campaign_context_routes import router as campaign_context_router
from .campaign_management_routes import router as campaign_management_router
from .detection_promotion_routes import router as detection_promotion_router
from .detection_review_routes import router as detection_review_router

router = APIRouter(tags=["detections"])
router.include_router(detection_review_router)
router.include_router(campaign_context_router)
router.include_router(campaign_management_router)
router.include_router(detection_promotion_router)
