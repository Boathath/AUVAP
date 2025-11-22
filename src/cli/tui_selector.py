from typing import List
from textual.app import App, ComposeResult
from textual.widgets import Header, Footer, DataTable, Button
from textual.containers import Container
from textual.binding import Binding
from textual.coordinate import Coordinate
from src.models.cve_candidate import CVECandidate

class CVETUISelector(App):
    """Full-screen TUI for CVE selection using Textual"""
    
    CSS = """
    Screen {
        background: $surface;
    }
    
    DataTable {
        height: 1fr;
    }
    
    #button-container {
        height: auto;
        padding: 1;
    }
    """
    
    BINDINGS = [
        Binding("q", "quit", "Quit"),
        Binding("space", "toggle_selection", "Toggle"),
        Binding("enter", "confirm", "Confirm"),
        Binding("a", "select_all", "Select All"),
    ]
    
    def __init__(self, cves: List[CVECandidate]):
        super().__init__()
        self.cves = cves
        self.selected_indices = set()
        self.selected_cves = []
    
    def compose(self) -> ComposeResult:
        """Create child widgets"""
        yield Header()
        yield DataTable(id="cve-table")
        yield Container(
            Button("Confirm Selection", id="confirm", variant="primary"),
            Button("Cancel", id="cancel", variant="error"),
            id="button-container"
        )
        yield Footer()
    
    def on_mount(self) -> None:
        """Setup table on mount"""
        table = self.query_one(DataTable)
        table.cursor_type = "row"
        table.zebra_stripes = True
        
        # Add columns
        table.add_columns("✓", "CVE ID", "Target:Port", "Service", 
                         "Severity", "CVSS", "Conf%", "Description")
        
        # Add rows
        for idx, cve in enumerate(self.cves):
            table.add_row(
                "",
                cve.cve_id,
                cve.get_target_string(),
                cve.service,
                cve.severity or "UNKNOWN",
                f"{cve.cvss_score:.1f}" if cve.cvss_score else "N/A",
                f"{cve.confidence}%",
                (cve.description or "No description")[:50] + "..."
            )
    
    def action_toggle_selection(self) -> None:
        """Toggle selection for current row"""
        table = self.query_one(DataTable)
        row_index = table.cursor_row
        
        if row_index in self.selected_indices:
            self.selected_indices.remove(row_index)
            table.update_cell_at(Coordinate(row_index, 0), "")
        else:
            self.selected_indices.add(row_index)
            table.update_cell_at(Coordinate(row_index, 0), "✓")
    
    def action_select_all(self) -> None:
        """Select all CVEs"""
        table = self.query_one(DataTable)
        for i in range(len(self.cves)):
            self.selected_indices.add(i)
            table.update_cell_at(Coordinate(i, 0), "✓")
    
    def action_confirm(self) -> None:
        """Confirm selection and exit"""
        self.selected_cves = [self.cves[i] for i in sorted(self.selected_indices)]
        self.exit(self.selected_cves)
    
    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle button presses"""
        if event.button.id == "confirm":
            self.action_confirm()
        elif event.button.id == "cancel":
            self.exit([])

def run_tui_selector(cves: List[CVECandidate]) -> List[CVECandidate]:
    """Run TUI selector and return selected CVEs"""
    app = CVETUISelector(cves)
    selected = app.run()
    return selected if selected else []
