#!/bin/bash
set -e

echo "================================================================"
echo "   CVE Pentest CLI - Installation Script"
echo "================================================================"
echo ""

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Helper functions
print_success() {
    echo -e "${GREEN}✓${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}⚠${NC} $1"
}

print_error() {
    echo -e "${RED}✗${NC} $1"
}

# Check if running on supported OS
check_os() {
    echo "Checking operating system..."
    
    if [[ ! -f /etc/os-release ]]; then
        print_error "Unsupported operating system"
        exit 1
    fi
    
    . /etc/os-release
    
    if [[ "$ID" == "ubuntu" || "$ID" == "debian" ]]; then
        print_success "Detected: $PRETTY_NAME"
    else
        print_warning "Not tested on $PRETTY_NAME - may encounter issues"
    fi
    echo ""
}

# Check Python version
check_python() {
    echo "Checking Python version..."
    
    if command -v python3.11 &> /dev/null; then
        PYTHON_VERSION=$(python3.11 --version | awk '{print $2}')
        print_success "Python 3.11 found: $PYTHON_VERSION"
        PYTHON_CMD="python3.11"
    elif command -v python3 &> /dev/null; then
        PYTHON_VERSION=$(python3 --version | awk '{print $2}')
        MAJOR=$(echo $PYTHON_VERSION | cut -d. -f1)
        MINOR=$(echo $PYTHON_VERSION | cut -d. -f2)
        
        if [[ $MAJOR -eq 3 && $MINOR -ge 11 ]]; then
            print_success "Python $PYTHON_VERSION found"
            PYTHON_CMD="python3"
        else
            print_error "Python 3.11+ required (found $PYTHON_VERSION)"
            echo "Install with: sudo apt install python3.11 python3.11-venv"
            exit 1
        fi
    else
        print_error "Python 3.11+ not found"
        echo "Install with: sudo apt install python3.11 python3.11-venv"
        exit 1
    fi
    echo ""
}

# Install system dependencies
install_system_deps() {
    echo "Installing system dependencies..."
    echo "This requires sudo privileges and may take several minutes."
    echo ""
    
    sudo apt update
    
    PACKAGES=(
        "python3-pip"
        "python3.11-venv"
        "nmap"
        "postgresql"
        "postgresql-contrib"
    )
    
    for package in "${PACKAGES[@]}"; do
        if dpkg -l | grep -q "^ii  $package"; then
            print_success "$package already installed"
        else
            echo "Installing $package..."
            sudo apt install -y "$package"
            print_success "$package installed"
        fi
    done
    
    # Metasploit (may not be in default repos)
    if command -v msfconsole &> /dev/null; then
        print_success "Metasploit Framework already installed"
    else
        echo "Installing Metasploit Framework..."
        if sudo apt install -y metasploit-framework 2>/dev/null; then
            print_success "Metasploit installed"
        else
            print_warning "Metasploit not available in default repos"
            echo "Install manually from: https://www.metasploit.com/"
        fi
    fi
    
    echo ""
}

# Create Python virtual environment
create_venv() {
    echo "Creating Python virtual environment..."
    
    if [[ -d venv ]]; then
        print_warning "Virtual environment already exists"
        read -p "Remove and recreate? [y/N]: " -n 1 -r
        echo
        if [[ $REPLY =~ ^[Yy]$ ]]; then
            rm -rf venv
        else
            print_success "Using existing venv"
            return
        fi
    fi
    
    $PYTHON_CMD -m venv venv
    print_success "Virtual environment created"
    echo ""
}

# Install Python dependencies
install_python_deps() {
    echo "Installing Python dependencies..."
    
    source venv/bin/activate
    
    pip install --upgrade pip
    pip install -r requirements.txt
    
    print_success "Python dependencies installed"
    echo ""
}

# Create directories
create_directories() {
    echo "Creating directories..."
    
    DIRS=(
        "logs"
        "reports"
        "config/rag_db"
    )
    
    for dir in "${DIRS[@]}"; do
        if [[ ! -d "$dir" ]]; then
            mkdir -p "$dir"
            print_success "Created: $dir"
        else
            print_success "Exists: $dir"
        fi
    done
    
    echo ""
}

# Setup configuration files
setup_config() {
    echo "Setting up configuration files..."
    
    # LLM config
    if [[ ! -f config/llm_config.json ]]; then
        if [[ -f config/llm_config.json.example ]]; then
            cp config/llm_config.json.example config/llm_config.json
            chmod 600 config/llm_config.json
            print_success "Created config/llm_config.json"
            print_warning "Edit this file to add your API keys!"
        else
            print_warning "config/llm_config.json.example not found"
        fi
    else
        print_success "config/llm_config.json already exists"
    fi
    
    # Authorized targets config
    if [[ ! -f config/authorized_targets.json ]]; then
        if [[ -f config/authorized_targets.json.example ]]; then
            cp config/authorized_targets.json.example config/authorized_targets.json
            chmod 600 config/authorized_targets.json
            print_success "Created config/authorized_targets.json"
            print_warning "Edit this file to add your authorized targets!"
        else
            print_warning "config/authorized_targets.json.example not found"
        fi
    else
        print_success "config/authorized_targets.json already exists"
    fi
    
    # Task config
    if [[ ! -f config/task_config.json ]]; then
        if [[ -f config/task_config.json.example ]]; then
            cp config/task_config.json.example config/task_config.json
            chmod 600 config/task_config.json
            print_success "Created config/task_config.json"
        fi
    else
        print_success "config/task_config.json already exists"
    fi
    
    echo ""
}

# Initialize Metasploit database
init_metasploit() {
    echo "Initializing Metasploit..."
    
    if command -v msfdb &> /dev/null; then
        # Check if already initialized
        if sudo msfdb status | grep -q "Running"; then
            print_success "Metasploit database already running"
        else
            echo "Initializing Metasploit database (this may take a minute)..."
            sudo msfdb init || print_warning "Metasploit database init had issues (may be OK)"
            print_success "Metasploit database initialized"
        fi
    else
        print_warning "msfdb command not found - skip Metasploit init"
    fi
    
    echo ""
}

# Start Metasploit RPC daemon
start_msfrpcd() {
    echo "Starting Metasploit RPC daemon..."
    
    if command -v msfrpcd &> /dev/null; then
        # Check if already running
        if pgrep -x "msfrpcd" > /dev/null; then
            print_success "msfrpcd already running"
        else
            echo "Starting msfrpcd..."
            msfrpcd -P msf -S -f -a 127.0.0.1 &
            sleep 3
            
            if pgrep -x "msfrpcd" > /dev/null; then
                print_success "msfrpcd started"
            else
                print_warning "msfrpcd may not have started correctly"
            fi
        fi
    else
        print_warning "msfrpcd not found - skip starting RPC daemon"
    fi
    
    echo ""
}

# Verify installation
verify_install() {
    echo "Verifying installation..."
    
    # Activate venv
    source venv/bin/activate
    
    # Test CLI
    if python src/cli.py --help &> /dev/null; then
        print_success "CLI executable"
    else
        print_error "CLI not working - check logs above"
        return 1
    fi
    
    # Check Nmap
    if command -v nmap &> /dev/null; then
        print_success "Nmap available"
    else
        print_warning "Nmap not found"
    fi
    
    # Check Metasploit RPC
    if curl -s http://127.0.0.1:55553/api/ &> /dev/null; then
        print_success "Metasploit RPC responding"
    else
        print_warning "Metasploit RPC not responding (may need manual start)"
    fi
    
    echo ""
}

# Print next steps
print_next_steps() {
    echo "================================================================"
    echo "   Installation Complete!"
    echo "================================================================"
    echo ""
    echo "Next steps:"
    echo ""
    echo "1. Edit configuration files:"
    echo "   nano config/llm_config.json          # Add your LLM API keys"
    echo "   nano config/authorized_targets.json  # Add authorized test targets"
    echo ""
    echo "2. Activate the virtual environment:"
    echo "   source venv/bin/activate"
    echo ""
    echo "3. Test the CLI:"
    echo "   python src/cli.py --help"
    echo ""
    echo "4. Run your first scan:"
    echo "   python src/cli.py --scan scan.xml --preview"
    echo ""
    echo "For more information:"
    echo "   - User Guide: docs/USER_GUIDE.md"
    echo "   - Deployment: docs/DEPLOYMENT.md"
    echo "   - Architecture: docs/ARCHITECTURE.md"
    echo ""
    echo "================================================================"
}

# Main installation flow
main() {
    check_os
    check_python
    install_system_deps
    create_venv
    install_python_deps
    create_directories
    setup_config
    init_metasploit
    start_msfrpcd
    verify_install
    print_next_steps
}

# Run main function
main
