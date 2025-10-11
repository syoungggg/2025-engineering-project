from flask import Flask, request, jsonify
from qr_decoder import decode_qr
from analyze_url import analyze_url  # URL 분석 함수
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
            url TEXT NOT NULL,
            label TEXT,
            analysis TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    # 의심 테이블
    c.execute('''
        CREATE TABLE IF NOT EXISTS suspected (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL UNIQUE,
            count INTEGER DEFAULT 1,
            last_analysis TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    # 신고 테이블
    c.execute('''
        CREATE TABLE IF NOT EXISTS reported (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL UNIQUE,
            last_analysis TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    conn.commit()
    conn.close()

init_db()

# -------------------
# DB 저장/관리 함수
# -------------------
def save_report(url, label, analysis):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    
    # 전체 기록 저장
    c.execute('''
        INSERT INTO reports (url, label, analysis)
        VALUES (?, ?, ?)
    ''', (url, label, json.dumps(analysis, ensure_ascii=False)))
    
    if label == "위험":
        # 위험이면 신고 DB에 저장
        c.execute('''
            INSERT OR REPLACE INTO reported (url, last_analysis, created_at)
            VALUES (?, ?, CURRENT_TIMESTAMP)
        ''', (url, json.dumps(analysis, ensure_ascii=False)))
    elif label == "의심":
        # 의심이면 의심 DB 확인 후 저장
        c.execute('SELECT count FROM suspected WHERE url=?', (url,))
        row = c.fetchone()
        if row:
            count = row[0] + 1
            if count >= 3:
                # 3번 쌓이면 신고 DB로 이동
                c.execute('DELETE FROM suspected WHERE url=?', (url,))
                c.execute('''
                    INSERT OR REPLACE INTO reported (url, last_analysis, created_at)
                    VALUES (?, ?, CURRENT_TIMESTAMP)
                ''', (url, json.dumps(analysis, ensure_ascii=False)))
            else:
                # 의심 DB에 count 업데이트
                c.execute('''
                    UPDATE suspected SET count=?, last_analysis=?, created_at=CURRENT_TIMESTAMP
                    WHERE url=?
                ''', (count, json.dumps(analysis, ensure_ascii=False), url))
        else:
            # 처음 의심이면 새로 추가
            c.execute('''
                INSERT INTO suspected (url, count, last_analysis)
                VALUES (?, 1, ?)
            ''', (url, json.dumps(analysis, ensure_ascii=False)))
    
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
        return jsonify({"decoded_url": None, "message": "No QR code found"})
    elif qr_text.startswith("Error:"):
        return jsonify({"decoded_url": None, "message": qr_text}), 500

    # URL 분석
    analysis_result = analyze_url(qr_text)
    label = analysis_result.get("label", "의심")

    # DB 저장/관리
    save_report(qr_text, label, analysis_result)

    return jsonify({
        "decoded_url": qr_text,
        "analysis": analysis_result,
        "label": label
    })

# -------------------
if __name__ == '__main__':
    app.run(debug=True)
