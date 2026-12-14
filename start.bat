@echo off
chcp 65001 >nul
setlocal

set "ROOT_DIR=%~dp0"
set "BACKEND_DIR=%ROOT_DIR%backend"

cd /d "%BACKEND_DIR%" || (
    echo [HATA] backend klasoru bulunamadi: "%BACKEND_DIR%"
    pause
    exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
    echo [KURULUM] Sanal ortam olusturuluyor...
    python -m venv .venv || (
        echo [HATA] Python venv olusturulamadi. Python 3.10+ kurulu oldugundan emin olun.
        pause
        exit /b 1
    )
    echo [KURULUM] Bagimliliklar yukleniyor...
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt || (
        echo [HATA] Paketler yuklenemedi.
        pause
        exit /b 1
    )
) else (
    ".venv\Scripts\python.exe" -c "import cryptography" 2>nul || (
        echo [GUNCELLEME] Yeni Python paketleri yukleniyor...
        ".venv\Scripts\python.exe" -m pip install -r requirements.txt || (
            echo [HATA] Paketler guncellenemedi.
            pause
            exit /b 1
        )
    )
)

if not exist "%ROOT_DIR%.env" (
    if exist "%ROOT_DIR%.env.example" (
        ".venv\Scripts\python.exe" -c "import pathlib, secrets; from cryptography.fernet import Fernet; root = pathlib.Path.cwd().parent; sk = root / 'backend' / '.secret.key'; fkey = ''; raw = sk.read_text(encoding='utf-8').strip() if sk.exists() else ''; exec('try:\n Fernet(raw.encode())\n fkey = raw\nexcept Exception:\n fkey = Fernet.generate_key().decode()'); adm = secrets.token_urlsafe(24); text = (root / '.env.example').read_text(encoding='utf-8').replace('BURNER_ADMIN_SECRET=change-me-to-a-long-random-secret', f'BURNER_ADMIN_SECRET={adm}').replace('BURNER_ENCRYPTION_KEY=', f'BURNER_ENCRYPTION_KEY={fkey}').replace('BURNER_ENABLE_MOCK_VAULT=false', 'BURNER_ENABLE_MOCK_VAULT=true'); (root / '.env').write_text(text, encoding='utf-8'); print(f'[KURULUM] .env olusturuldu. BURNER_ADMIN_SECRET={adm}')" || (
            echo [HATA] .env olusturulamadi.
            pause
            exit /b 1
        )
    )
)

echo [BASLATILIYOR] Mock AI sunucusu (http://127.0.0.1:8001)...
start "Burner Key - Mock AI (:8001)" /D "%BACKEND_DIR%" cmd /k ".venv\Scripts\python.exe mock_upstream.py"

echo [BASLATILIYOR] Burner Key Proxy ^& Arayuz (http://127.0.0.1:8000)...
start "Burner Key - Proxy & UI (:8000)" /D "%BACKEND_DIR%" cmd /k ".venv\Scripts\python.exe main.py"

timeout /t 2 /nobreak >nul
start "" "http://127.0.0.1:8000"

echo.
echo [HAZIR] Burner Key calisiyor: http://127.0.0.1:8000
echo Kapatmak icin acilan iki terminal penceresini kapatabilirsiniz.
endlocal
