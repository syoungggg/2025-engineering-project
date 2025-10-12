from flask import Flask, request, jsonify
from qr_decoder import decode_qr
from analyze_url import analyze_url
import os
import sqlite3
import json

# -------------------
# Flask 서버 설정
# -------------------
app = Flask(__name__)

UPLOAD_FOLDER = 'uploads'
if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)

app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
DB_PATH = 'reports.db'

# -------------------
# DB 초기화
# -------------------
def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    
    # 전체 기록 테이블
    c.execute('''
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            original_url TEXT NOT NULL,
            final_url TEXT,
            domain TEXT,
            ssl_valid BOOLEAN,
            whois_creation_date TEXT,
            virustotal_score TEXT,
            phishtank_result BOOLEAN,
            label TEXT,
            count INTEGER DEFAULT 1,
            analysis_json TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # 의심 테이블
    c.execute('''
        CREATE TABLE IF NOT EXISTS suspected (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            original_url TEXT NOT NULL UNIQUE,
            final_url TEXT,
            domain TEXT,
            ssl_valid BOOLEAN,
            whois_creation_date TEXT,
            virustotal_score TEXT,
            phishtank_result BOOLEAN,
            label TEXT,
            count INTEGER DEFAULT 1,
            analysis_json TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # 경고/위험 테이블
    c.execute('''
        CREATE TABLE IF NOT EXISTS warning (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            original_url TEXT NOT NULL UNIQUE,
            final_url TEXT,
            domain TEXT,
            ssl_valid BOOLEAN,
            whois_creation_date TEXT,
            virustotal_score TEXT,
            phishtank_result BOOLEAN,
            label TEXT,
            count INTEGER DEFAULT 1,
            analysis_json TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')

    conn.commit()
    conn.close()

init_db()

# -------------------
# DB 저장/관리 함수
# -------------------
def save_report(analysis_result):
    url = analysis_result["original_url"]
    label = analysis_result.get("label", "의심")

    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()

    # 1️⃣ 전체 기록 저장
    c.execute('''
        INSERT INTO reports (
            original_url, final_url, domain, ssl_valid, whois_creation_date,
            virustotal_score, phishtank_result, label, count, analysis_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (
        url,
        analysis_result.get("final_url"),
        analysis_result.get("domain"),
        analysis_result.get("ssl_valid"),
        analysis_result.get("whois_creation_date"),
        analysis_result.get("virustotal_score"),
        analysis_result.get("phishtank_result"),
        label,
        1,
        json.dumps(analysis_result, ensure_ascii=False)
    ))

    # 2️⃣ 위험 URL 처리
    if label == "위험":
        c.execute('SELECT count FROM warning WHERE original_url=?', (url,))
        row = c.fetchone()
        if row:
            total_count = row[0] + 1
            c.execute('''
                UPDATE warning
                SET final_url=?, domain=?, ssl_valid=?, whois_creation_date=?,
                    virustotal_score=?, phishtank_result=?, label=?, count=?, analysis_json=?, created_at=CURRENT_TIMESTAMP
                WHERE original_url=?
            ''', (
                analysis_result.get("final_url"),
                analysis_result.get("domain"),
                analysis_result.get("ssl_valid"),
                analysis_result.get("whois_creation_date"),
                analysis_result.get("virustotal_score"),
                analysis_result.get("phishtank_result"),
                label,
                total_count,
                json.dumps(analysis_result, ensure_ascii=False),
                url
            ))
        else:
            c.execute('''
                INSERT INTO warning (
                    original_url, final_url, domain, ssl_valid, whois_creation_date,
                    virustotal_score, phishtank_result, label, count, analysis_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
            ''', (
                url,
                analysis_result.get("final_url"),
                analysis_result.get("domain"),
                analysis_result.get("ssl_valid"),
                analysis_result.get("whois_creation_date"),
                analysis_result.get("virustotal_score"),
                analysis_result.get("phishtank_result"),
                label,
                1,
                json.dumps(analysis_result, ensure_ascii=False)
            ))

    # 3️⃣ 의심 URL 처리
    elif label == "의심":
        c.execute('SELECT id, count FROM suspected WHERE original_url=?', (url,))
        row = c.fetchone()
        if row:
            suspected_id, count = row
            count += 1
            if count >= 3:
                # 3회 이상이면 warning 테이블로 이동 후 의심에서 삭제
                c.execute('DELETE FROM suspected WHERE id=?', (suspected_id,))

                c.execute('SELECT count FROM warning WHERE original_url=?', (url,))
                w_row = c.fetchone()
                if w_row:
                    total_count = w_row[0] + count
                    c.execute('''
                        UPDATE warning
                        SET final_url=?, domain=?, ssl_valid=?, whois_creation_date=?,
                            virustotal_score=?, phishtank_result=?, label=?, count=?, analysis_json=?, created_at=CURRENT_TIMESTAMP
                        WHERE original_url=?
                    ''', (
                        analysis_result.get("final_url"),
                        analysis_result.get("domain"),
                        analysis_result.get("ssl_valid"),
                        analysis_result.get("whois_creation_date"),
                        analysis_result.get("virustotal_score"),
                        analysis_result.get("phishtank_result"),
                        "위험",
                        total_count,
                        json.dumps(analysis_result, ensure_ascii=False),
                        url
                    ))
                else:
                    c.execute('''
                        INSERT INTO warning (
                            original_url, final_url, domain, ssl_valid, whois_creation_date,
                            virustotal_score, phishtank_result, label, count, analysis_json, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                    ''', (
                        url,
                        analysis_result.get("final_url"),
                        analysis_result.get("domain"),
                        analysis_result.get("ssl_valid"),
                        analysis_result.get("whois_creation_date"),
                        analysis_result.get("virustotal_score"),
                        analysis_result.get("phishtank_result"),
                        "위험",
                        count,
                        json.dumps(analysis_result, ensure_ascii=False)
                    ))
            else:
                c.execute('''
                    UPDATE suspected
                    SET final_url=?, domain=?, ssl_valid=?, whois_creation_date=?,
                        virustotal_score=?, phishtank_result=?, label=?, count=?, analysis_json=?, created_at=CURRENT_TIMESTAMP
                    WHERE id=?
                ''', (
                    analysis_result.get("final_url"),
                    analysis_result.get("domain"),
                    analysis_result.get("ssl_valid"),
                    analysis_result.get("whois_creation_date"),
                    analysis_result.get("virustotal_score"),
                    analysis_result.get("phishtank_result"),
                    label,
                    count,
                    json.dumps(analysis_result, ensure_ascii=False),
                    suspected_id
                ))
        else:
            c.execute('''
                INSERT INTO suspected (
                    original_url, final_url, domain, ssl_valid, whois_creation_date,
                    virustotal_score, phishtank_result, label, count, analysis_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                url,
                analysis_result.get("final_url"),
                analysis_result.get("domain"),
                analysis_result.get("ssl_valid"),
                analysis_result.get("whois_creation_date"),
                analysis_result.get("virustotal_score"),
                analysis_result.get("phishtank_result"),
                label,
                1,
                json.dumps(analysis_result, ensure_ascii=False)
            ))

    conn.commit()
    conn.close()

# -------------------
# Health 체크
# -------------------
@app.route('/health', methods=['GET'])
def health():
    return jsonify({"status": "ok"})

# -------------------
# QR 업로드 + 디코드 + URL 분석 + DB 저장
# -------------------
@app.route('/decode_qr', methods=['POST'])
def decode_qr_route():
    if 'file' not in request.files:
        return jsonify({"error": "No file part"}), 400

    file = request.files['file']
    if file.filename == '':
        return jsonify({"error": "No selected file"}), 400

    file_path = os.path.join(app.config['UPLOAD_FOLDER'], file.filename)
    file.save(file_path)

    # QR 디코딩
    qr_text = decode_qr(file_path)
    if qr_text is None:
        return jsonify({"decoded_url": None, "message": "No QR code found"}), 200
    elif qr_text.startswith("Error:"):
        return jsonify({"decoded_url": None, "message": qr_text}), 500

    # URL 분석
    analysis_result = analyze_url(qr_text)

    # DB 저장/관리
    save_report(analysis_result)

    return jsonify({
        "decoded_url": qr_text,
        "analysis": analysis_result,
        "label": analysis_result.get("label", "의심")
    })

# -------------------
if __name__ == '__main__':
    app.run(debug=True)
