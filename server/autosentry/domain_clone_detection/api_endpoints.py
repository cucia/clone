"""
Domain Clone Detection API Endpoints
Provides REST API endpoints for domain clone detection functionality
"""

from flask import Flask, request, jsonify, Blueprint
from flask_cors import CORS
import asyncio
import json
from datetime import datetime
import logging
from typing import Dict, Optional

# Import our domain clone detection module
from .domain_clone_detection import scan_for_domain_clones

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Create Blueprint for domain clone detection endpoints
domain_clone_bp = Blueprint('domain_clone_detection', __name__, url_prefix='/api/domain-clone-detection')

@domain_clone_bp.route('/scan', methods=['POST'])
def scan_domain_clones():
    """
    POST /api/domain-clone-detection/scan
    Scan for domain clones with similar spellings/variations
    
    Request Body:
    {
        "domain": "example.com",
        "max_results": 10  // optional, defaults to 10
    }
    
    Response:
    {
        "status": "success",
        "data": {
            "target_domain": "example.com",
            "scan_timestamp": "2025-09-02T00:45:00",
            "total_clones_found": 3,
            "clone_domains": [
                {
                    "domain": "examp1e.com",
                    "similarity_score": 0.923,
                    "detection_timestamp": "2025-09-02T00:45:15",
                    "registrar": "GoDaddy"
                }
            ]
        }
    }
    """
    try:
        # Validate request
        if not request.is_json:
            return jsonify({
                "status": "error",
                "message": "Request must be JSON"
            }), 400
        
        data = request.get_json()
        
        # Validate required fields
        if 'domain' not in data:
            return jsonify({
                "status": "error",
                "message": "Domain field is required"
            }), 400
        
        domain = data['domain'].strip()
        max_results = data.get('max_results', 10)
        
        # Validate domain format
        if not domain or '.' not in domain:
            return jsonify({
                "status": "error",
                "message": "Invalid domain format"
            }), 400
        
        # Validate max_results
        if not isinstance(max_results, int) or max_results < 1 or max_results > 50:
            return jsonify({
                "status": "error",
                "message": "max_results must be an integer between 1 and 50"
            }), 400
        
        logger.info(f"Starting domain clone detection scan for: {domain}")
        
        # Run the async scan function
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        
        try:
            result = loop.run_until_complete(
                scan_for_domain_clones(domain, max_results)
            )
        finally:
            loop.close()
        
        logger.info(f"Domain clone detection completed for {domain}. Found {result['total_clones_found']} similar domains")
        
        return jsonify({
            "status": "success",
            "data": result
        }), 200
        
    except Exception as e:
        logger.error(f"Error in domain clone detection scan: {str(e)}")
        return jsonify({
            "status": "error",
            "message": f"Internal server error: {str(e)}"
        }), 500

@domain_clone_bp.route('/health', methods=['GET'])
def health_check():
    """
    GET /api/domain-clone-detection/health
    Health check endpoint
    """
    return jsonify({
        "status": "healthy",
        "service": "domain-clone-detection",
        "timestamp": datetime.now().isoformat()
    }), 200

@domain_clone_bp.route('/info', methods=['GET'])
def service_info():
    """
    GET /api/domain-clone-detection/info
    Get information about the domain clone detection service
    """
    return jsonify({
        "service": "Auto Sentry Domain Clone Detection",
        "version": "1.0.0",
        "description": "Detects similar domain names that could be used for phishing or impersonation",
        "detection_methods": [
            "Typosquatting (character substitution, insertion, deletion)",
            "Homograph attacks (similar-looking characters)",
            "Domain name variations (prefixes, suffixes, TLD changes)"
        ],
        "endpoints": {
            "scan": {
                "method": "POST",
                "path": "/api/domain-clone-detection/scan",
                "description": "Scan for domain clones"
            },
            "health": {
                "method": "GET",
                "path": "/api/domain-clone-detection/health",
                "description": "Health check"
            },
            "info": {
                "method": "GET",
                "path": "/api/domain-clone-detection/info",
                "description": "Service information"
            }
        }
    }), 200

@domain_clone_bp.route('/variations/<domain>', methods=['GET'])
def preview_variations(domain):
    """
    GET /api/domain-clone-detection/variations/<domain>
    Preview domain variations without checking existence (for testing)
    """
    try:
        from .domain_clone_detection import DomainCloneDetector
        
        detector = DomainCloneDetector(domain, 20)
        typo_vars = list(detector.generate_typosquatting_variations())[:20]
        homograph_vars = list(detector.generate_homograph_variations())[:10]
        
        return jsonify({
            "status": "success",
            "data": {
                "target_domain": domain,
                "typosquatting_variations": typo_vars,
                "homograph_variations": homograph_vars,
                "total_variations": len(typo_vars) + len(homograph_vars)
            }
        }), 200
        
    except Exception as e:
        return jsonify({
            "status": "error",
            "message": f"Error generating variations: {str(e)}"
        }), 500

# Function to register the blueprint with the main Flask app
def register_domain_clone_routes(app: Flask):
    """Register domain clone detection routes with the Flask app"""
    app.register_blueprint(domain_clone_bp)
    logger.info("Domain clone detection routes registered successfully")

# For testing purposes
if __name__ == '__main__':
    app = Flask(__name__)
    CORS(app)
    register_domain_clone_routes(app)
    app.run(debug=True, port=5001)