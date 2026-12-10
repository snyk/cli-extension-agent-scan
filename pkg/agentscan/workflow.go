package agentscan

import (
	"fmt"

	"github.com/snyk/go-application-framework/pkg/workflow"
)

const (
	ScanWorkflowIDStr = "agent-scan"

	AgentScanBinaryVersion = "0.7.4"

	AgentScanBinaryChecksumLinuxAmd64   = "48928eadda397f1843b6258de6830e0950fea3c3d56f84dad797beba2b07e6e7"
	AgentScanBinaryChecksumLinuxArm64   = "deb5b8b878ee84945388f72c312b25b4eb50f808cb781e64d433f5f1eaac84c4"
	AgentScanBinaryChecksumMacOSArm64   = "684a924248328657d879e627892f68de7612c5c2752941947aca97e02d090f09"
	AgentScanBinaryChecksumMacOSIntel   = "022c8a6f9669deec884d39ed287259af0bde5834886a995b0bb0386e61ec2725"
	AgentScanBinaryChecksumWindowsAmd64 = "9521761c1964a49d17cbe5a8456d490ffa625e8be7114ceee85db06c97b484df"
)

var (
	ScanWorkflowID workflow.Identifier = workflow.NewWorkflowIdentifier(ScanWorkflowIDStr)

	ScanDataTypeID workflow.Identifier = workflow.NewTypeIdentifier(ScanWorkflowID, ScanWorkflowIDStr)
)

// Init initializes the DepGraph workflow.
func Init(engine workflow.Engine) error {
	flags := getFlagSet()
	engine.GetConfiguration().AddAlternativeKeys(FlagTenantID, []string{"SNYK_TENANT_ID"})
	_, err := engine.Register(
		ScanWorkflowID,
		workflow.ConfigurationOptionsFromFlagset(flags),
		Workflow)
	if err != nil {
		return fmt.Errorf("failed to register workflow: %w", err)
	}

	return nil
}
