#!/usr/bin/env python3
"""
Model Selection Utility for AUVAP LLM
Allows users to interactively select and configure LLM models
"""

import sys
import os
from pathlib import Path
from typing import List, Dict, Any

# Add src to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from rich.console import Console
from rich.table import Table
from rich.prompt import Prompt, Confirm
from src.config.config_manager import ConfigManager

console = Console()

def list_available_models():
    """List all available models with details"""
    try:
        config_manager = ConfigManager()
        llm_config = config_manager.get_llm_config()
        models = llm_config.get('models', {})
        default_model = config_manager.get_default_model()
        
        console.print("[bold]🤖 Available LLM Models:[/bold]")
        
        # Create table
        table = Table(title="Configured LLM Models")
        table.add_column("No.", style="cyan", width=4)
        table.add_column("Model Name", style="green")
        table.add_column("Provider", style="blue")
        table.add_column("API Base", style="yellow")
        table.add_column("Current", style="magenta")
        
        for i, (model_name, model_config) in enumerate(models.items(), 1):
            provider = model_config.get('provider', 'unknown')
            api_base = model_config.get('api_base', 'default')
            current_marker = "✓" if model_name == default_model else ""
            
            # Truncate long API base URLs
            if len(api_base) > 30:
                api_base = api_base[:27] + "..."
            
            table.add_row(str(i), model_name, provider, api_base, current_marker)
        
        console.print(table)
        
        # Show current configuration
        console.print(f"\n[bold]Current Configuration:[/bold]")
        console.print(f"  • Default Model: {default_model}")
        console.print(f"  • Fallback Models: {', '.join(config_manager.get_fallback_models())}")
        
        return list(models.keys()), default_model, config_manager
        
    except Exception as e:
        console.print(f"[red]❌ Error loading configuration: {e}[/red]")
        return [], None, None

def select_model_interactive():
    """Interactive model selection"""
    available_models, current_model, config_manager = list_available_models()
    
    if not available_models:
        console.print("[red]❌ No models available in configuration[/red]")
        return False
    
    if not Confirm.ask("\n[bold]Change the default model?[/bold]", default=False):
        console.print("[yellow]Keeping current configuration[/yellow]")
        return True
    
    # Get user choice
    choice = Prompt.ask(
        f"\n[bold]Select model (1-{len(available_models)})[/bold]",
        choices=[str(i) for i in range(1, len(available_models) + 1)],
        default=str(available_models.index(current_model) + 1) if current_model in available_models else "1"
    )
    
    selected_model = available_models[int(choice) - 1]
    
    # Show selected model details
    if not config_manager:
        console.print("[red]❌ Config manager not available[/red]")
        return False
        
    llm_config = config_manager.get_llm_config()
    model_config = llm_config.get('models', {}).get(selected_model, {})
    
    console.print(f"\n[green]Selected Model Details:[/green]")
    console.print(f"  • Model: {selected_model}")
    console.print(f"  • Provider: {model_config.get('provider', 'unknown')}")
    console.print(f"  • API Base: {model_config.get('api_base', 'default')}")
    console.print(f"  • Temperature: {model_config.get('temperature', 'N/A')}")
    console.print(f"  • Max Tokens: {model_config.get('max_tokens', 'N/A')}")
    console.print(f"  • Priority: {model_config.get('priority', 'N/A')}")
    
    # Check for API key requirements
    api_key = model_config.get('api_key', '')
    if api_key.startswith('${') and api_key.endswith('}'):
        env_var = api_key[2:-1]
        if not os.getenv(env_var):
            console.print(f"[red]⚠️  Environment variable {env_var} is not set![/red]")
            console.print(f"[yellow]Please set it with: export {env_var}=your_api_key[/yellow]")
            if not Confirm.ask("Continue anyway?", default=False):
                return False
    
    # Confirm selection
    if Confirm.ask(f"\n[bold]Set {selected_model} as default model?[/bold]", default=True):
        # Update configuration
        config_file = Path("config/llm_config.json")
        try:
            import json
            with open(config_file, 'r') as f:
                config_data = json.load(f)
            
            config_data['default_model'] = selected_model
            
            with open(config_file, 'w') as f:
                json.dump(config_data, f, indent=2)
            
            console.print(f"[green]✅ Default model updated to {selected_model}[/green]")
            console.print("[yellow]💡 Restart the application to use the new model[/yellow]")
            return True
            
        except Exception as e:
            console.print(f"[red]❌ Failed to update configuration: {e}[/red]")
            return False
    
    return False

def show_current_config():
    """Show current model configuration"""
    console.print("[bold]🔍 Current Model Configuration[/bold]")
    
    try:
        config_manager = ConfigManager()
        llm_config = config_manager.get_llm_config()
        
        # Default model
        default_model = config_manager.get_default_model()
        console.print(f"\n[green]Default Model:[/green] {default_model}")
        
        # Model details
        models = llm_config.get('models', {})
        if default_model in models:
            model_config = models[default_model]
            console.print(f"[blue]Provider:[/blue] {model_config.get('provider', 'unknown')}")
            console.print(f"[blue]API Base:[/blue] {model_config.get('api_base', 'default')}")
            console.print(f"[blue]Temperature:[/blue] {model_config.get('temperature', 'N/A')}")
            console.print(f"[blue]Max Tokens:[/blue] {model_config.get('max_tokens', 'N/A')}")
        
        # Fallback chain
        fallback_models = config_manager.get_fallback_models()
        console.print(f"\n[green]Fallback Chain:[/green]")
        for i, model in enumerate(fallback_models, 1):
            console.print(f"  {i}. {model}")
        
        # Environment variables
        console.print(f"\n[green]Required Environment Variables:[/green]")
        for model_name, model_config in models.items():
            api_key = model_config.get('api_key', '')
            if api_key.startswith('${') and api_key.endswith('}'):
                env_var = api_key[2:-1]
                status = "✅" if os.getenv(env_var) else "❌"
                console.print(f"  {status} {env_var}")
        
    except Exception as e:
        console.print(f"[red]❌ Error: {e}[/red]")

def main():
    """Main entry point"""
    console.print(Panel.fit(
        "[bold blue]🤖 AUVAP LLM Model Selection Utility[/bold blue]\n"
        "Configure and select LLM models for vulnerability testing",
        border_style="blue"
    ))
    
    while True:
        console.print("\n[bold]📋 Model Selection Menu:[/bold]")
        console.print("1) List available models")
        console.print("2) Show current configuration") 
        console.print("3) Change default model")
        console.print("4) Exit")
        
        choice = Prompt.ask(
            "Select an option",
            choices=["1", "2", "3", "4"],
            default="1"
        )
        
        if choice == "1":
            list_available_models()
        elif choice == "2":
            show_current_config()
        elif choice == "3":
            select_model_interactive()
        elif choice == "4":
            console.print("[green]👋 Goodbye![/green]")
            break

if __name__ == "__main__":
    from rich.panel import Panel
    main()