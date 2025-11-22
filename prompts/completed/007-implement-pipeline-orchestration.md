# Phase 7: Pipeline Orchestration

<objective>
Wire all components together into a complete CVE verification pipeline. This phase orchestrates scan parsing, LLM planning, tool execution, result evaluation, and RAG learning into a cohesive workflow.

This is Phase 7 of 10 - the integration phase.
</objective>

<context>
Previous phases built individual components. Now we connect them:
- Phase 1: Core infrastructure
- Phase 2: Parsing & enrichment
- Phase 3: CLI & selection
- Phase 4: LLM integration
- Phase 5: Tool execution
- Phase 6: Safety & logging

This phase creates the main pipeline that executes the full verification workflow.

Located at `/home/jay/Auvap/AUVAP_LLM/`.
</context>

<requirements>
## Directory Structure

```
src/
└── pipeline/
    ├── __init__.py
    ├── pentest_pipeline.py
    └── cve_verifier.py
```

## CVE Verifier

File: `src/pipeline/cve_verifier.py`

```python
class CVEVerifier:
    """Verify a single CVE through LLM planning and tool execution"""
    
    def __init__(self, llm_manager: LLMManager, tool_executor: ToolExecutor,
                 rag_manager: Optional[RAGManager] = None, dry_run: bool = False):
        self.llm_manager = llm_manager
        self.tool_executor = tool_executor
        self.rag_manager = rag_manager
        self.dry_run = dry_run
        self.logger = logging.getLogger(__name__)
    
    def verify(self, cve: CVECandidate, model_name: Optional[str] = None,
              force: bool = False) -> dict:
        """
        Verify a single CVE
        
        Workflow:
        1. LLM generates exploitation plan
        2. Execute tool (if not dry-run)
        3. LLM evaluates result
        4. Store result in RAG
        5. Return verification result
        
        Returns:
            Verification result dict with verdict, confidence, evidence
        """
        self.logger.info(f"Starting verification of {cve.cve_id} on {cve.get_target_string()}")
        
        try:
            # Step 1: Generate plan
            plan = self._generate_plan(cve, model_name)
            self.logger.info(f"Plan: Use {plan['tool']} - {plan['rationale']}")
            
            # Step 2: Execute tool
            if self.dry_run:
                self.logger.info("Dry-run mode: Skipping tool execution")
                tool_result = ToolResult(
                    success=True,
                    output="[DRY RUN] Simulated execution",
                    error=None,
                    execution_time=0,
                    tool_name=plan['tool']
                )
            else:
                tool_result = self.tool_executor.execute_tool(
                    tool_name=plan['tool'],
                    params=plan['params'],
                    cve=cve,
                    force=force
                )
            
            # Log tool output to RAG
            if self.rag_manager and tool_result.output:
                self.rag_manager.add_tool_output(
                    cve.cve_id,
                    plan['tool'],
                    tool_result.output
                )
            
            # Step 3: Evaluate result
            evaluation = self._evaluate_result(
                cve, plan['tool'], tool_result, plan['expected_result'], model_name
            )
            
            # Step 4: Store result in RAG
            if self.rag_manager:
                self.rag_manager.add_verification_result(
                    cve.cve_id,
                    evaluation['verdict'],
                    evaluation['confidence'],
                    evaluation['evidence']
                )
                
                # Store false positive pattern if applicable
                if evaluation['verdict'] == 'FALSE_POSITIVE':
                    pattern = self._extract_fp_pattern(cve, tool_result)
                    self.rag_manager.add_false_positive(cve.cve_id, pattern)
            
            # Step 5: Return result
            return {
                "cve_id": cve.cve_id,
                "target": cve.get_target_string(),
                "verdict": evaluation['verdict'],
                "confidence": evaluation['confidence'],
                "evidence": evaluation['evidence'],
                "tool_used": plan['tool'],
                "execution_time": tool_result.execution_time,
                "timestamp": datetime.now().isoformat()
            }
        
        except Exception as e:
            self.logger.error(f"Verification failed for {cve.cve_id}: {e}")
            return {
                "cve_id": cve.cve_id,
                "target": cve.get_target_string(),
                "verdict": "ERROR",
                "confidence": 0,
                "evidence": [str(e)],
                "tool_used": None,
                "execution_time": 0,
                "timestamp": datetime.now().isoformat()
            }
    
    def _generate_plan(self, cve: CVECandidate, model_name: Optional[str]) -> dict:
        """Generate exploitation plan via LLM"""
        prompt = PromptTemplates.plan_exploitation(cve)
        response = self.llm_manager.call_with_rag(
            prompt=prompt,
            cve_id=cve.cve_id,
            model_name=model_name,
            rag_manager=self.rag_manager
        )
        
        if response.error:
            raise ValueError(f"LLM plan generation failed: {response.error}")
        
        if not response.parsed_json:
            raise ValueError("LLM did not return valid JSON plan")
        
        # Validate plan structure
        required_fields = ['tool', 'params', 'rationale', 'expected_result']
        if not all(field in response.parsed_json for field in required_fields):
            raise ValueError(f"Plan missing required fields: {required_fields}")
        
        return response.parsed_json
    
    def _evaluate_result(self, cve: CVECandidate, tool_name: str,
                        tool_result: ToolResult, expected_result: str,
                        model_name: Optional[str]) -> dict:
        """Evaluate tool execution result via LLM"""
        if not tool_result.success:
            # Tool failed - likely not vulnerable
            return {
                "verdict": "FALSE_POSITIVE",
                "confidence": 70,
                "evidence": [f"Tool execution failed: {tool_result.error}"]
            }
        
        prompt = PromptTemplates.evaluate_result(
            cve, tool_name, tool_result.output, expected_result
        )
        
        response = self.llm_manager.call_with_rag(
            prompt=prompt,
            cve_id=cve.cve_id,
            model_name=model_name,
            rag_manager=self.rag_manager
        )
        
        if response.error or not response.parsed_json:
            # Default to CONFIRMED with low confidence if LLM fails
            return {
                "verdict": "CONFIRMED",
                "confidence": 50,
                "evidence": ["LLM evaluation failed, manual review needed"]
            }
        
        return response.parsed_json
    
    def _extract_fp_pattern(self, cve: CVECandidate, tool_result: ToolResult) -> str:
        """Extract false positive pattern for learning"""
        return f"{cve.service} {cve.version or 'unknown'} - {tool_result.output[:100]}"
```

## Pentest Pipeline

File: `src/pipeline/pentest_pipeline.py`

```python
class PentestPipeline:
    """Main penetration testing pipeline orchestrator"""
    
    def __init__(self, config_manager: ConfigManager, model_name: Optional[str] = None,
                 dry_run: bool = False, use_rag: bool = True):
        self.config_manager = config_manager
        self.model_name = model_name
        self.dry_run = dry_run
        self.logger = logging.getLogger(__name__)
        
        # Initialize components
        self.llm_manager = LLMManager(config_manager)
        self.tool_executor = ToolExecutor(config_manager)
        
        # Initialize RAG if enabled
        if use_rag:
            session_id = f"session_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
            self.rag_manager = RAGManager(session_id)
            self.logger.info(f"RAG enabled: {session_id}")
        else:
            self.rag_manager = None
            self.logger.info("RAG disabled")
        
        # Create verifier
        self.verifier = CVEVerifier(
            self.llm_manager,
            self.tool_executor,
            self.rag_manager,
            self.dry_run
        )
    
    def execute(self, cves: List[CVECandidate], force: bool = False,
               max_cves: Optional[int] = None) -> List[dict]:
        """
        Execute pentest pipeline on CVE list
        
        Args:
            cves: List of CVE candidates to verify
            force: Bypass safety checks
            max_cves: Maximum CVEs to process
        
        Returns:
            List of verification results
        """
        if max_cves:
            cves = cves[:max_cves]
        
        self.logger.info(f"Starting pipeline for {len(cves)} CVEs")
        print(f"\n🚀 Starting CVE verification pipeline")
        print(f"   CVEs to test: {len(cves)}")
        print(f"   Model: {self.model_name or 'default'}")
        print(f"   Dry-run: {self.dry_run}")
        print(f"   RAG: {'enabled' if self.rag_manager else 'disabled'}")
        print()
        
        results = []
        
        for idx, cve in enumerate(cves, 1):
            print(f"[{idx}/{len(cves)}] Testing {cve.cve_id} on {cve.get_target_string()}...")
            
            try:
                result = self.verifier.verify(cve, self.model_name, force=force)
                results.append(result)
                
                # Print immediate result
                verdict_emoji = {
                    'EXPLOITED': '💥',
                    'CONFIRMED': '✅',
                    'FALSE_POSITIVE': '❌',
                    'ERROR': '⚠️'
                }
                emoji = verdict_emoji.get(result['verdict'], '❓')
                print(f"   {emoji} {result['verdict']} (confidence: {result['confidence']}%)")
                
            except KeyboardInterrupt:
                print("\n\n⚠️  Pipeline interrupted by user")
                break
            
            except Exception as e:
                self.logger.error(f"Failed to verify {cve.cve_id}: {e}")
                print(f"   ⚠️  ERROR: {e}")
        
        print(f"\n✅ Pipeline complete: {len(results)} CVEs processed")
        self._print_summary(results)
        
        return results
    
    def _print_summary(self, results: List[dict]):
        """Print results summary"""
        total = len(results)
        by_verdict = {}
        for result in results:
            verdict = result['verdict']
            by_verdict[verdict] = by_verdict.get(verdict, 0) + 1
        
        print("\n📊 Results Summary:")
        print(f"   Total: {total}")
        for verdict, count in sorted(by_verdict.items()):
            print(f"   {verdict}: {count}")
        
        if self.rag_manager:
            session_summary = self.rag_manager.get_session_summary()
            print(f"\n💾 RAG Session: {session_summary.get('session_id', 'unknown')}")
            print(f"   Documents stored: {session_summary.get('total_documents', 0)}")
    
    def get_results_summary(self, results: List[dict]) -> dict:
        """Get structured summary of results"""
        total = len(results)
        by_verdict = {}
        by_service = {}
        
        for result in results:
            verdict = result['verdict']
            by_verdict[verdict] = by_verdict.get(verdict, 0) + 1
            
            # Extract service from target (requires CVE lookup)
            # For now, just count totals
        
        return {
            'total_cves': total,
            'exploited': by_verdict.get('EXPLOITED', 0),
            'confirmed': by_verdict.get('CONFIRMED', 0),
            'false_positives': by_verdict.get('FALSE_POSITIVE', 0),
            'errors': by_verdict.get('ERROR', 0),
            'rag_session': self.rag_manager.session_id if self.rag_manager else None
        }
```

## CLI Integration

Update `src/cli.py` to use pipeline:

```python
elif args.start:
    # Execute pentest
    print(f"\n🚀 Starting pentest on {len(cves)} CVEs...")
    
    # Create pipeline
    from src.pipeline.pentest_pipeline import PentestPipeline
    
    pipeline = PentestPipeline(
        config_manager=ConfigManager(),
        model_name=args.model,
        dry_run=args.dry_run,
        use_rag=True
    )
    
    # Execute
    results = pipeline.execute(cves, force=args.force, max_cves=args.max_cves)
    
    # Save results
    output_path = args.output or Path(f"reports/pentest_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    
    with open(output_path, 'w') as f:
        json.dump({
            'summary': pipeline.get_results_summary(results),
            'results': results
        }, f, indent=2)
    
    print(f"\n💾 Results saved to: {output_path}")
    return 0
```

## Testing

File: `tests/test_pipeline.py`

```python
def test_cve_verifier_workflow():
    """Test complete CVE verification workflow"""

def test_pipeline_execute():
    """Test pipeline execution with mock components"""

def test_pipeline_handles_errors():
    """Test pipeline continues after CVE verification error"""

def test_pipeline_respects_max_cves():
    """Test pipeline stops at max_cves limit"""

def test_dry_run_mode():
    """Test dry-run mode skips tool execution"""
```

</requirements>

<implementation>
1. Implement CVEVerifier with 5-step workflow
2. Implement PentestPipeline with progress tracking
3. Integrate pipeline into CLI
4. Add result summarization
5. Test end-to-end workflow with sample CVEs
</implementation>

<output>
- `./src/pipeline/cve_verifier.py`
- `./src/pipeline/pentest_pipeline.py`
- Update `./src/cli.py` (integrate pipeline)
- `./tests/test_pipeline.py`
</output>

<verification>
1. **End-to-end test**: `python src/cli.py --scan tests/fixtures/sample_nessus.xml --dry-run --start`
2. **Real execution**: Test with one CVE against authorized target
3. **Progress displayed**: Verify emoji indicators and progress counter
4. **Results saved**: Check output JSON file created
5. **Tests pass**: `pytest tests/test_pipeline.py -v`
</verification>

<success_criteria>
- [ ] CVEVerifier implements 5-step workflow
- [ ] PentestPipeline orchestrates all components
- [ ] Progress tracking with emojis and counters
- [ ] Results summary printed at end
- [ ] Results saved to JSON file
- [ ] Dry-run mode works (no tool execution)
- [ ] Pipeline continues after individual CVE errors
- [ ] RAG integration stores all data
- [ ] At least 5 test cases
</success_criteria>

<notes>
**This is the integration phase** - if components don't work together, debug interface boundaries. Most issues will be data format mismatches between components.

**For AI Agent**: Test incrementally. First test CVEVerifier with one CVE, then PentestPipeline with multiple CVEs. Use dry-run mode extensively during testing.
</notes>
