# Start the Quantum-Proof Backend in WSL Ubuntu
Write-Host "Starting Quantum-Proof Backend in WSL Ubuntu..." -ForegroundColor Cyan

$WSL_DISTRO = "Ubuntu"
$PROJECT_ROOT = "/mnt/c/Users/offic/Desktop/Quantum-Proof"
$BACKEND_DIR = "$PROJECT_ROOT/backend"
$PYTHON_EXEC = "$BACKEND_DIR/venv/bin/python3"

wsl -d $WSL_DISTRO sh -c "cd $BACKEND_DIR && $PYTHON_EXEC main.py"
