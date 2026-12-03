$proc = Start-Process python -ArgumentList "-m", "uvicorn", "app.main:app", "--port", "8000" -PassThru
try {
    Start-Sleep -Seconds 3
    npm run test:promptfoo
} finally {
    if ($proc -and -not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force
    }
}
