import json
import fitz
import spacy
import csv
import io
import os
import re
import google.generativeai as genai
from flask import Flask, render_template, request, redirect, url_for, make_response, session
from flask_session import Session
from dotenv import load_dotenv

load_dotenv()  # Load GEMINI_API_KEY from .env
from reportlab.lib.pagesizes import letter, A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from reportlab.lib.units import inch
from datetime import datetime
import secrets

# --- Initialize Flask App ---
app = Flask(__name__)
app.secret_key = secrets.token_hex(32)
app.config['SESSION_TYPE'] = 'filesystem'
app.config['SESSION_FILE_DIR'] = os.path.join(os.path.dirname(__file__), 'flask_session')
app.config['SESSION_PERMANENT'] = False
app.config['PERMANENT_SESSION_LIFETIME'] = 3600
Session(app)  # Initialize server-side filesystem sessions

# --- Load NLP model and framework controls once ---
nlp = spacy.load("en_core_web_sm")

try:
    with open("iso_27001_controls.json", "r") as f:
        iso_controls = json.load(f)
except (FileNotFoundError, json.JSONDecodeError) as e:
    print(f"Error loading ISO 27001 controls: {e}")
    iso_controls = {}

try:
    with open("nist_csf_controls.json", "r") as f:
        nist_csf_controls = json.load(f)
except (FileNotFoundError, json.JSONDecodeError) as e:
    print(f"Error loading NIST CSF controls: {e}")
    nist_csf_controls = {}

frameworks = {
    "iso27001": {"name": "ISO 27001", "controls": iso_controls},
    "nistcsf":  {"name": "NIST CSF 2.0", "controls": nist_csf_controls}
}

# --- AI Recommendations Generator ---
def generate_ai_recommendations(gap_report, framework_controls, framework_name):
    """Generate actionable recommendations for missing and partial controls using Gemini AI."""
    missing_controls = {cid: data for cid, data in gap_report.items() if data['status'] == 'Missing'}
    partial_controls = {cid: data for cid, data in gap_report.items() if data['status'] == 'Partial'}

    if not missing_controls and not partial_controls:
        return {}, {}

    # Build the list of controls to analyse (cap to avoid exceeding free-tier token limits)
    lines = []
    for cid, data in list(missing_controls.items())[:10]:
        desc = framework_controls.get(cid, {}).get('description', '')[:120]
        lines.append(f"MISSING | {cid} | {data['title']} | {desc}")
    for cid, data in list(partial_controls.items())[:5]:
        desc = framework_controls.get(cid, {}).get('description', '')[:120]
        lines.append(f"PARTIAL | {cid} | {data['title']} | {desc}")

    controls_text = "\n".join(lines)

    prompt = f"""You are a senior {framework_name} compliance consultant. The following controls were identified as gaps in an organisation's security policy document.

Format: STATUS | CONTROL_ID | TITLE | DESCRIPTION
{controls_text}

Return a single JSON object with exactly this structure (no markdown, no explanation — raw JSON only):
{{
  "missing": {{
    "CONTROL_ID": {{
      "title": "control title",
      "recommendation": "2-3 sentence specific and actionable recommendation",
      "steps": ["step 1", "step 2", "step 3", "step 4", "step 5"]
    }}
  }},
  "partial": {{
    "CONTROL_ID": {{
      "title": "control title",
      "recommendation": "2-3 sentence specific and actionable recommendation",
      "steps": ["step 1", "step 2", "step 3", "step 4", "step 5"]
    }}
  }}
}}

Only include controls listed above. Tailor each recommendation to that specific control."""

    api_key = os.environ.get('GEMINI_API_KEY')
    if not api_key:
        print("DEBUG: GEMINI_API_KEY is not set or not loaded from .env")
        return {}, {}

    try:
        genai.configure(api_key=api_key)
        model = genai.GenerativeModel('gemini-2.0-flash-lite')
        response = model.generate_content(prompt)
        text = response.text

        # Extract JSON — strip any accidental markdown fences
        json_match = re.search(r'\{.*\}', text, re.DOTALL)
        if json_match:
            result = json.loads(json_match.group())
            return result.get('missing', {}), result.get('partial', {})
        else:
            print(f"DEBUG: Could not find JSON in Gemini response: {text[:200]}")
    except Exception as e:
        print(f"DEBUG: AI recommendations error: {e}")

    return {}, {}

# --- Milestone 1: Policy Parser ---
def extract_text_from_pdf(pdf_path):
    try:
        print(f"DEBUG: Attempting to open PDF: {pdf_path}")
        document = fitz.open(pdf_path)
        text = ""
        print(f"DEBUG: PDF has {len(document)} pages")
        for page_num in range(len(document)):
            page = document.load_page(page_num)
            page_text = page.get_text()
            text += page_text
            print(f"DEBUG: Page {page_num + 1} extracted {len(page_text)} characters")
        document.close()
        print(f"DEBUG: Total extracted text length: {len(text)}")
        return text if text.strip() else None
    except Exception as e:
        print(f"DEBUG: Error in extract_text_from_pdf: {e}")
        return None

# --- Milestone 3: NLP Matching Engine ---
def find_matches(policy_sentences, iso_controls):
    matches = {}
    for control_id, control_data in iso_controls.items():
        control_keywords = control_data.get("keywords", [])
        for i, sentence in enumerate(policy_sentences):
            for keyword in control_keywords:
                if keyword.lower() in sentence.lower():
                    if control_id not in matches:
                        matches[control_id] = []
                    matches[control_id].append({
                        "sentence_number": i + 1,
                        "sentence": sentence,
                        "keyword_matched": keyword
                    })
    return matches

# --- Milestone 4: Gap Analyzer ---
def analyze_gaps(iso_controls, found_matches):
    gap_report = {}
    for control_id, control_data in iso_controls.items():
        status = "Missing"
        match_info = []
        if control_id in found_matches:
            total_keywords = len(control_data.get("keywords", []))
            matched_keywords_count = len({match["keyword_matched"] for match in found_matches[control_id]})
            if total_keywords > 0:
                match_percentage = (matched_keywords_count / total_keywords) * 100
                if match_percentage >= 50:
                    status = "Covered"
                else:
                    status = "Partial"
            else:
                if matched_keywords_count > 0:
                    status = "Covered"
                else:
                    status = "Missing"
            match_info = found_matches[control_id]
        gap_report[control_id] = {
            "title": control_data.get("title", "N/A"),
            "status": status,
            "matches": match_info
        }
    return gap_report

# --- PDF Generation Functions ---
def create_report_pdf(gap_report, framework_name, stats):
    """Generate PDF report for gap analysis results"""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4)
    styles = getSampleStyleSheet()
    story = []
    
    # Title
    title_style = ParagraphStyle(
        'CustomTitle',
        parent=styles['Heading1'],
        fontSize=20,
        spaceAfter=30,
        alignment=1  # Center alignment
    )
    story.append(Paragraph("Gap Analysis Report", title_style))
    story.append(Paragraph(f"Framework: {framework_name}", styles['Heading2']))
    story.append(Paragraph(f"Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", styles['Normal']))
    story.append(Spacer(1, 20))
    
    # Statistics Summary
    story.append(Paragraph("Summary Statistics", styles['Heading2']))
    stats_data = [
        ['Metric', 'Count', 'Percentage'],
        ['Covered Controls', str(stats.get('covered_count', 0)), f"{stats.get('covered_percentage', 0)}%"],
        ['Partial Controls', str(stats.get('partial_count', 0)), f"{stats.get('partial_percentage', 0)}%"],
        ['Missing Controls', str(stats.get('missing_count', 0)), f"{stats.get('missing_percentage', 0)}%"],
        ['Total Controls', str(stats.get('total_count', 0)), '100%']
    ]
    
    stats_table = Table(stats_data)
    stats_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, 0), 14),
        ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
        ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
        ('GRID', (0, 0), (-1, -1), 1, colors.black)
    ]))
    story.append(stats_table)
    story.append(Spacer(1, 20))
    
    # Detailed Analysis
    story.append(Paragraph("Detailed Control Analysis", styles['Heading2']))
    
    # Create table data
    table_data = [['Control ID', 'Control Title', 'Status']]
    for control_id, data in gap_report.items():
        table_data.append([
            control_id,
            data['title'][:50] + ('...' if len(data['title']) > 50 else ''),
            data['status']
        ])
    
    # Create table 
    table = Table(table_data, colWidths=[1.5*inch, 3.5*inch, 1*inch]) 
    table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, 0), 12),
        ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
        ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
        ('GRID', (0, 0), (-1, -1), 1, colors.black),
        ('FONTSIZE', (0, 1), (-1, -1), 8),
    ]))
    
    # Color code status cells
    for i, row in enumerate(table_data[1:], 1):
        status = row[2]
        if status == 'Covered':
            table.setStyle(TableStyle([('BACKGROUND', (2, i), (2, i), colors.lightgreen)]))
        elif status == 'Partial':
            table.setStyle(TableStyle([('BACKGROUND', (2, i), (2, i), colors.yellow)]))
        elif status == 'Missing':
            table.setStyle(TableStyle([('BACKGROUND', (2, i), (2, i), colors.lightcoral)]))
    
    story.append(table)
    
    # Build PDF
    doc.build(story)
    buffer.seek(0)
    return buffer

def create_recommendations_pdf(missing_controls, partial_controls, stats):
    """Generate PDF for recommendations"""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4)
    styles = getSampleStyleSheet()
    story = []
    
    # Title
    title_style = ParagraphStyle(
        'CustomTitle',
        parent=styles['Heading1'],
        fontSize=20,
        spaceAfter=30,
        alignment=1
    )
    story.append(Paragraph("Policy Recommendations Report", title_style))
    story.append(Paragraph(f"Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", styles['Normal']))
    story.append(Spacer(1, 20)) 
    
    # Summary
    story.append(Paragraph("Executive Summary", styles['Heading2']))
    summary_text = f"""
    This report provides detailed recommendations for addressing compliance gaps identified in your organization's policies.
    A total of {len(missing_controls) + len(partial_controls)} recommendations have been generated to improve your security posture.
    """
    story.append(Paragraph(summary_text, styles['Normal']))
    story.append(Spacer(1, 20))
    
    # Missing Controls Recommendations
    if missing_controls:
        story.append(Paragraph("Missing Controls Recommendations", styles['Heading2']))
        for control_id, data in missing_controls.items():
            story.append(Paragraph(f"Control {control_id}: {data['title']}", styles['Heading3']))
            story.append(Paragraph(f"<b>Recommendation:</b> {data['recommendation']}", styles['Normal']))
            story.append(Paragraph("<b>Implementation Steps:</b>", styles['Normal']))
            
            for i, step in enumerate(data['steps'], 1):
                story.append(Paragraph(f"{i}. {step}", styles['Normal']))
            story.append(Spacer(1, 15))
    
    # Partial Controls Recommendations
    if partial_controls:
        story.append(Paragraph("Partial Controls Enhancement", styles['Heading2']))
        for control_id, data in partial_controls.items():
            story.append(Paragraph(f"Control {control_id}: {data['title']}", styles['Heading3']))
            story.append(Paragraph(f"<b>Recommendation:</b> {data['recommendation']}", styles['Normal']))
            story.append(Paragraph("<b>Enhancement Steps:</b>", styles['Normal']))
            
            for i, step in enumerate(data['steps'], 1):
                story.append(Paragraph(f"{i}. {step}", styles['Normal']))
            story.append(Spacer(1, 15))
    
    # Build PDF
    doc.build(story)
    buffer.seek(0)
    return buffer

# --- Flask Routes ---
@app.route("/")
def index():
    return render_template("index.html", frameworks=frameworks)

@app.route("/analyze", methods=["POST"])
def analyze():
    selected_framework = request.form.get("framework")
    if selected_framework not in frameworks:
        return redirect(url_for("index"))
    
    controls_to_analyze = frameworks[selected_framework]["controls"]
    framework_name = frameworks[selected_framework]["name"]
    uploaded_file = request.files.get('policy_file')
    policy_text = ""
    
    print(f"DEBUG: Uploaded file: {uploaded_file}") 
    print(f"DEBUG: Filename: {uploaded_file.filename if uploaded_file else 'None'}")
    
    if uploaded_file and uploaded_file.filename != '' and uploaded_file.filename.endswith('.pdf'):
        try:
            import os
            upload_folder = 'uploads'
            if not os.path.exists(upload_folder):
                os.makedirs(upload_folder)
            
            file_path = os.path.join(upload_folder, uploaded_file.filename)
            uploaded_file.save(file_path)
            print(f"DEBUG: File saved to: {file_path}")
            
            policy_text = extract_text_from_pdf(file_path)
            print(f"DEBUG: Extracted text length: {len(policy_text) if policy_text else 0}")
            print(f"DEBUG: First 200 chars: {policy_text[:200] if policy_text else 'None'}")
            
            os.remove(file_path)
            
            if not policy_text or policy_text.strip() == "":
                print("DEBUG: No text extracted from PDF, using fallback")
                policy_text = "Error: Could not extract text from the uploaded PDF file. Please ensure the PDF contains readable text."
                
        except Exception as e:
            print(f"DEBUG: Error processing PDF: {e}")
            policy_text = f"Error processing PDF: {str(e)}"
    else:
        print("DEBUG: No valid PDF file uploaded, using sample text")
        policy_text = """
        All user accounts must be uniquely identifiable and assigned to individuals.
        Access rights shall be granted based on the principle of least privilege.
        Periodic reviews of access rights shall be conducted every 90 days.
        """
    
    doc = nlp(policy_text)
    sentences = [sent.text.strip() for sent in doc.sents if sent.text.strip()]
    found_matches = find_matches(sentences, controls_to_analyze)
    gap_analysis_report = analyze_gaps(controls_to_analyze, found_matches)
    
    # Calculate statistics
    covered_count = sum(1 for data in gap_analysis_report.values() if data['status'] == 'Covered')
    partial_count = sum(1 for data in gap_analysis_report.values() if data['status'] == 'Partial')
    missing_count = sum(1 for data in gap_analysis_report.values() if data['status'] == 'Missing')
    total_count = len(gap_analysis_report)
    
    covered_percentage = round((covered_count / total_count) * 100) if total_count > 0 else 0
    partial_percentage = round((partial_count / total_count) * 100) if total_count > 0 else 0
    missing_percentage = round((missing_count / total_count) * 100) if total_count > 0 else 0
    
    # Store analysis results in session for PDF generation
    session['gap_report'] = gap_analysis_report
    session['framework_name'] = framework_name
    session['framework_key'] = selected_framework
    session['stats'] = {
        'covered_count': covered_count,
        'partial_count': partial_count,
        'missing_count': missing_count,
        'total_count': total_count,
        'covered_percentage': covered_percentage,
        'partial_percentage': partial_percentage,
        'missing_percentage': missing_percentage
    }
    session.modified = True  # Ensure session is saved
    
    print(f"DEBUG: Session data stored - gap_report keys: {len(gap_analysis_report)}")
    print(f"DEBUG: Session ID: {session.get('_id', 'No ID')}")
    
    return render_template("report.html",
                           gap_report=gap_analysis_report,
                           framework_name=framework_name,
                           covered_count=covered_count,
                           partial_count=partial_count,
                           missing_count=missing_count,
                           total_count=total_count,
                           covered_percentage=covered_percentage,
                           partial_percentage=partial_percentage,
                           missing_percentage=missing_percentage)

@app.route("/report")
def report():
    """Display the gap analysis report page"""
    # Get analysis results from session
    gap_report = session.get('gap_report', {})
    framework_name = session.get('framework_name', 'Unknown Framework')
    stats = session.get('stats', {})
    
    print(f"DEBUG /report: gap_report exists: {bool(gap_report)}")
    print(f"DEBUG /report: stats exists: {bool(stats)}")
    
    if not gap_report:
        print("DEBUG /report: No gap_report in session, redirecting to index")
        return redirect(url_for('index'))
    
    return render_template("report.html",
                           gap_report=gap_report,
                           framework_name=framework_name,
                           covered_count=stats.get('covered_count', 0),
                           partial_count=stats.get('partial_count', 0),
                           missing_count=stats.get('missing_count', 0),
                           total_count=stats.get('total_count', 0),
                           covered_percentage=stats.get('covered_percentage', 0),
                           partial_percentage=stats.get('partial_percentage', 0),
                           missing_percentage=stats.get('missing_percentage', 0))

@app.route("/recommendations")
def recommendations():
    gap_report = session.get('gap_report', {})

    print(f"DEBUG /recommendations: gap_report exists: {bool(gap_report)}")

    if not gap_report:
        return redirect(url_for('index'))

    # Get the framework-specific controls for recommendation generation
    framework_key = session.get('framework_key', 'iso27001')
    framework_name = session.get('framework_name', 'ISO 27001')
    framework_controls = frameworks.get(framework_key, {}).get('controls', iso_controls)

    # Generate AI-powered recommendations
    missing_controls, partial_controls = generate_ai_recommendations(gap_report, framework_controls, framework_name)

    # Calculate stats
    total_recommendations = len(missing_controls) + len(partial_controls)
    high_priority_count = len(missing_controls)
    estimated_days = total_recommendations * 15

    # Store in session for PDF export
    session['missing_controls'] = missing_controls
    session['partial_controls'] = partial_controls
    session['recommendation_stats'] = {
        'total_recommendations': total_recommendations,
        'high_priority_count': high_priority_count,
        'estimated_days': estimated_days
    }
    session.modified = True

    return render_template("recommendations.html",
                           missing_controls=missing_controls,
                           partial_controls=partial_controls,
                           recommendations_count=total_recommendations,
                           high_priority_count=high_priority_count,
                           estimated_days=estimated_days)

@app.route("/export_report_pdf")
def export_report_pdf():
    """Export gap analysis report as PDF"""
    gap_report = session.get('gap_report')
    framework_name = session.get('framework_name', 'Unknown Framework')
    stats = session.get('stats')
    
    # Debug: Check if session data exists
    print(f"DEBUG /export_report_pdf: gap_report exists: {gap_report is not None}")
    print(f"DEBUG /export_report_pdf: framework_name: {framework_name}")
    print(f"DEBUG /export_report_pdf: stats exists: {stats is not None}")
    
    if not gap_report or not stats:
        # Redirect back to index if no data in session
        print("DEBUG /export_report_pdf: No data in session, redirecting to index")
        return redirect(url_for('index'))
    
    try:
        pdf_buffer = create_report_pdf(gap_report, framework_name, stats)

        response = make_response(pdf_buffer.getvalue())
        response.headers['Content-Type'] = 'application/pdf'
        response.headers['Content-Disposition'] = f'attachment; filename=gap_analysis_report_{datetime.now().strftime("%Y%m%d_%H%M%S")}.pdf'
        
        print("DEBUG /export_report_pdf: PDF generated successfully")
        return response
    except Exception as e:
        print(f"DEBUG /export_report_pdf: Error generating PDF: {e}")
        import traceback
        traceback.print_exc()
        return redirect(url_for('report'))

@app.route("/export_recommendations_pdf")  
def export_recommendations_pdf():
    """Export recommendations as PDF"""
    missing_controls = session.get('missing_controls', {})
    partial_controls = session.get('partial_controls', {})
    stats = session.get('recommendation_stats', {})
    
    print(f"DEBUG /export_recommendations_pdf: missing_controls: {len(missing_controls)}")
    print(f"DEBUG /export_recommendations_pdf: partial_controls: {len(partial_controls)}")
    
    if not missing_controls and not partial_controls:   
        print("DEBUG /export_recommendations_pdf: No recommendations in session")
        return redirect(url_for('recommendations'))
    
    try:
        pdf_buffer = create_recommendations_pdf(missing_controls, partial_controls, stats)
        
        response = make_response(pdf_buffer.getvalue())
        response.headers['Content-Type'] = 'application/pdf'
        response.headers['Content-Disposition'] = f'attachment; filename=policy_recommendations_{datetime.now().strftime("%Y%m%d_%H%M%S")}.pdf'
        
        print("DEBUG /export_recommendations_pdf: PDF generated successfully")
        return response
    except Exception as e:
        print(f"DEBUG /export_recommendations_pdf: Error generating PDF: {e}")
        import traceback
        traceback.print_exc()
        return redirect(url_for('recommendations'))

@app.route('/export_csv')
def export_csv():
    """Export gap analysis as CSV"""
    gap_report = session.get('gap_report', {})
    
    if not gap_report:
        return redirect(url_for('index'))
    
    si = io.StringIO()
    cw = csv.writer(si)
    cw.writerow(["Control ID", "Title", "Status", "Matched Keywords"])
    
    for control_id, data in gap_report.items():
        matched_keywords = ', '.join([match['keyword_matched'] for match in data['matches']])
        cw.writerow([
            control_id,
            data['title'],
            data['status'],
            matched_keywords
        ])
    
    response = make_response(si.getvalue())
    response.headers["Content-Disposition"] = f"attachment; filename=gap_analysis_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    response.headers["Content-type"] = "text/csv"
    
    return response

if __name__ == "__main__":
    app.run(debug=True)