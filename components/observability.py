import pulumi
import pulumi_azure_native.applicationinsights as applicationinsights
import pulumi_azure_native.operationalinsights as operationalinsights


class ObservabilityArgs:
    def __init__(
        self,
        prefix: str,
        rg_name: pulumi.Input[str],
        rg_location: pulumi.Input[str],
        log_retention_days: int,
        log_daily_quota_gb: float,
        common_tags: dict,
    ):
        self.prefix = prefix
        self.rg_name = rg_name
        self.rg_location = rg_location
        self.log_retention_days = log_retention_days
        self.log_daily_quota_gb = log_daily_quota_gb
        self.common_tags = common_tags


class ObservabilityComponent(pulumi.ComponentResource):
    """Log Analytics Workspace and Application Insights (workspace-based).

    Outputs:
        log_workspace  — operationalinsights.Workspace resource
        app_insights   — applicationinsights.Component resource
    """

    def __init__(
        self,
        name: str,
        args: ObservabilityArgs,
        opts: pulumi.ResourceOptions = None,
    ):
        super().__init__("azure-arch:index:ObservabilityComponent", name, {}, opts)

        child_opts = pulumi.ResourceOptions(parent=self)
        p = args.prefix

        self.log_workspace = operationalinsights.Workspace(
            f"{p}-log-workspace",
            resource_group_name=args.rg_name,
            location=args.rg_location,
            sku=operationalinsights.WorkspaceSkuArgs(name="PerGB2018"),
            retention_in_days=args.log_retention_days,
            workspace_capping=operationalinsights.WorkspaceCappingArgs(
                daily_quota_gb=args.log_daily_quota_gb,
            ),
            tags={**args.common_tags, "Component": "LogAnalyticsWorkspace", "Tier": "Monitoring"},
            opts=child_opts,
        )

        self.app_insights = applicationinsights.Component(
            f"{p}-app-insights",
            resource_group_name=args.rg_name,
            location=args.rg_location,
            application_type="web",
            kind="web",
            workspace_resource_id=self.log_workspace.id,
            tags={**args.common_tags, "Component": "ApplicationInsights", "Tier": "Monitoring"},
            opts=child_opts,
        )

        self.register_outputs({
            "log_workspace_id": self.log_workspace.id,
            "app_insights_connection_string": self.app_insights.connection_string,
        })
