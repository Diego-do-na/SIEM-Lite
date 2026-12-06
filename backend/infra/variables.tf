variable "aws_region" {
    description = "AWS region where the infrastructure is deployed"
    type = string
}

variable "project_name" {
    description = "Project name, used as a prefix for resources"
    type = string
    default = "siem-lite"
}

variable "environment" {
    description = "Deployment environment (dev, staging, prod)"
    type = string
    default = "dev"
}

variable "alert_email" {
    description = "Email address that receives SNS alerts"
    type = string
    sensitive = true
}

variable "bedrock_model_id" {
    description = "Bedrock inference profile ID used for triage and insights"
    type = string
    default = "us.anthropic.claude-sonnet-4-6"
}

variable "ip_ttl_days" {
    description = "Days an IP record lives in the baseline before expiring via TTL"
    type = number
    default = 30
}

variable "enable_behavior_baseline" {
    description = "Flag to enable/disable the behavior multiplier (Rule 3)"
    type = bool
}

variable "baseline_n0_days" {
    description = "Days of activity until full confidence (100%) in the baseline"
    type = number
    default = 14
}

variable "baseline_z_low" {
    description = "Z-score considered clearly normal"
    type = number
    default = 1.0
}

variable "baseline_z_high" {
    description = "Z-score considered clearly anomalous"
    type = number
    default = 3.0
}

variable "baseline_time_amplitude" {
    description = "Amplitude of the time-of-day multiplier (1 +/- this value)"
    type = number
    default = 0.5
}

variable "baseline_ip_bump_same_range" {
    description = "Multiplier bump for a new IP within an already-known range"
    type = number
    default = 0.25
}

variable "baseline_ip_bump_new_range" {
    description = "Multiplier bump for an IP in a never-seen range"
    type = number
    default = 0.75
}

variable "baseline_m_max" {
    description = "Global cap on the behavior multiplier"
    type = number
    default = 2.0
}

variable "enable_cloudtrail" {
    description = "Create a CloudTrail trail and its log bucket. Keep false if the account already has a multi-region management trail"
    type = bool
    default = false
}

variable "enable_config" {
    description = "Create the AWS Config recorder (one per region) and its delivery bucket. SOAR needs it to recreate a deleted trail"
    type = bool
    default = false
}

variable "enable_event_rules" {
    description = "Enable the EventBridge rules and the Glue schedules. Keep false while testing so the deployment does not react to real events"
    type = bool
    default = true
}

variable "dashboard_origins" {
    description = "Extra origins allowed to call the API and to receive the Cognito login redirect (local development), without a trailing slash. The CloudFront address of the dashboard is added automatically"
    type = list(string)
    default = ["http://localhost:5173"]
}

variable "enable_cli_auth" {
    description = "Allow getting Cognito tokens from the CLI with the admin auth flow. Only for testing (scripts/smoke-test.sh); keep false in any shared deployment"
    type = bool
    default = false
}

variable "monthly_budget_usd" {
    description = "Monthly cost (USD) of the whole AWS account that triggers the budget emails"
    type = number
    default = 5
}

variable "log_retention_days" {
    description = "Days the Lambda logs are kept in CloudWatch. Must be a value CloudWatch Logs accepts (1, 3, 5, 7, 14, 30, 60, 90, ... 365 ...)"
    type = number
    default = 30

    validation {
        condition = contains([1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653], var.log_retention_days)
        error_message = "log_retention_days must be one of the retention values CloudWatch Logs supports, for example 7, 14, 30, 90 or 365."
    }
}

variable "cognito_mfa" {
    description = "Multi-factor authentication for the dashboard users: OFF, OPTIONAL or ON. With ON every user sets up an authenticator app (TOTP) at the next sign-in"
    type = string
    default = "OFF"

    validation {
        condition = contains(["OFF", "OPTIONAL", "ON"], var.cognito_mfa)
        error_message = "cognito_mfa must be OFF, OPTIONAL or ON."
    }
}

variable "tags" {
    description = "Common tags applied to all resources"
    type = map(string)
    default = {
        Project = "siem-lite"
    }
}