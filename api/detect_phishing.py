import json
import os
import sys

# Ensure Vercel can find the core logic file (phishing_detector.py)
# The parent directory needs to be added to the path
sys.path.append(os.path.dirname(os.path.dirname(__file__)))

# Import your analysis function
from phishing_detector import analyze_email_headers

def handler(request):
    """
    Vercel Serverless Function entry point (the API handler).
    It expects a POST request with the raw email headers in the body.
    """
    
    # 1. Check Request Method
    if request.method != 'POST':
        return {
            'statusCode': 405,
            'headers': {'Content-Type': 'application/json'},
            'body': json.dumps({"error": "Method Not Allowed. Use POST."})
        }

    # 2. Extract Data from Request Body
    try:
        data = json.loads(request.body)
        raw_email_data = data.get('raw_email', '')
        
        if not raw_email_data:
             return {
                'statusCode': 400,
                'headers': {'Content-Type': 'application/json'},
                'body': json.dumps({"error": "Missing 'raw_email' in request body."})
            }

    except json.JSONDecodeError:
        return {
            'statusCode': 400,
            'headers': {'Content-Type': 'application/json'},
            'body': json.dumps({"error": "Invalid JSON format."})
        }

    # 3. Process the Data using Your Module
    analysis_result = analyze_email_headers(raw_email_data)

    # 4. Return the API Response
    return {
        'statusCode': 200,
        'headers': {'Content-Type': 'application/json'},
        'body': json.dumps(analysis_result, indent=2)
    }

# Note on Vercel Python Function Signature:
# Vercel uses the Werkzeug wrapper for AWS Lambda, which simplifies 
# the request/response object. The example above is a common pattern 
# for handling this in Vercel's environment.