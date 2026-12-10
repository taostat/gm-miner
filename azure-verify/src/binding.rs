use anyhow::{bail, Result};

use crate::{arm::ArmDeployment, AzureProvider};

/// Model identity observed on the bound account through ARM.
#[derive(Debug, Clone)]
pub struct AzureDeployment {
    pub name: String,
    pub format: Option<String>,
    pub model: Option<String>,
    pub version: Option<String>,
}

/// Whether a deployment has the identity and model format served by this adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeploymentBinding {
    /// The deployment name equals its ARM model name and the adapter serves its format.
    Servable,
    /// The deployment name equals its ARM model name, but its format belongs to another model family.
    OtherModelFormat,
}

impl From<&ArmDeployment> for AzureDeployment {
    fn from(deployment: &ArmDeployment) -> Self {
        Self {
            name: deployment.name.clone(),
            format: deployment.properties.model.format.clone(),
            model: deployment.properties.model.name.clone(),
            version: deployment.properties.model.version.clone(),
        }
    }
}

impl AzureDeployment {
    /// Validate the name and classify the format of one ARM deployment.
    ///
    /// # Errors
    /// The ARM model name must be present and match the deployment name exactly;
    /// the model format must also be present.
    pub fn verify_binding(&self, provider: AzureProvider) -> Result<DeploymentBinding> {
        let model = self.model.as_deref().filter(|s| !s.trim().is_empty());
        let format = self.format.as_deref().filter(|s| !s.trim().is_empty());
        let Some(format) = format else {
            bail!("{}", self.binding_error(provider, model, None));
        };
        if model != Some(self.name.as_str()) {
            bail!("{}", self.binding_error(provider, model, Some(format)));
        }
        if format == provider.model_format() {
            Ok(DeploymentBinding::Servable)
        } else {
            Ok(DeploymentBinding::OtherModelFormat)
        }
    }

    fn binding_error(
        &self,
        provider: AzureProvider,
        model: Option<&str>,
        format: Option<&str>,
    ) -> String {
        let name = self.name.escape_debug();
        let model_name = model.unwrap_or("<missing>").escape_debug();
        let model_format = format.unwrap_or("<missing>").escape_debug();
        let format_requirement = if format.is_none() {
            " ARM model.format must be present."
        } else {
            ""
        };
        let fix = match model {
            None => format!(
                "Delete '{name}' and recreate it from the intended model under that model's exact name"
            ),
            Some(model) if model == self.name => format!(
                "Delete '{name}' and recreate it as '{model_name}' with the model format specified"
            ),
            Some(_) => format!(
                "Delete '{name}' and recreate it as '{model_name}', matching case exactly"
            ),
        };
        format!(
            "{} deployment '{name}' reports model '{model_name}' (format '{model_format}'). On the bound account, each Azure deployment must serve the model it is named after.{format_requirement} This binding error takes the worker offline. Azure cannot rename a deployment. {fix}, or delete it if gm does not need it. Then run `gmcli doctor`. See docs/foundry-setup.md.",
            provider.label()
        )
    }
}

pub(crate) fn assert_deployment_bindings(
    provider: AzureProvider,
    deployments: &[ArmDeployment],
) -> Result<()> {
    for deployment in deployments {
        AzureDeployment::from(deployment).verify_binding(provider)?;
    }
    Ok(())
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "unit tests intentionally fail hard on invalid fixtures"
)]
mod tests {
    use crate::{AzureDeployment, AzureProvider, DeploymentBinding};

    fn deployment(name: &str, format: Option<&str>, model: Option<&str>) -> AzureDeployment {
        AzureDeployment {
            name: name.to_owned(),
            format: format.map(str::to_owned),
            model: model.map(str::to_owned),
            version: Some("1".to_owned()),
        }
    }

    fn arm_deployment(name: &str, format: &str, model: &str) -> crate::arm::ArmDeployment {
        serde_json::from_value(serde_json::json!({
            "name": name,
            "properties": {
                "model": {
                    "format": format,
                    "name": model,
                    "version": "1"
                }
            }
        }))
        .expect("ARM deployment fixture must parse")
    }

    #[test]
    fn an_honestly_named_deployment_of_any_model_is_servable() {
        let openai = deployment("gpt-99-future", Some("OpenAI"), Some("gpt-99-future"));
        let foundry = deployment(
            "claude-zeta-9-9",
            Some("Anthropic"),
            Some("claude-zeta-9-9"),
        );

        assert!(matches!(
            openai.verify_binding(AzureProvider::OpenAi),
            Ok(DeploymentBinding::Servable)
        ));
        assert!(matches!(
            foundry.verify_binding(AzureProvider::Foundry),
            Ok(DeploymentBinding::Servable)
        ));
    }

    #[test]
    fn aliases_report_the_deployment_model_and_doctor_fix() {
        let cases = [
            (
                deployment("gm-echo-test", Some("OpenAI"), Some("gpt-5")),
                AzureProvider::OpenAi,
                "gm-echo-test",
                "gpt-5",
            ),
            (
                deployment("my-claude", Some("Anthropic"), Some("claude-sonnet-5")),
                AzureProvider::Foundry,
                "my-claude",
                "claude-sonnet-5",
            ),
        ];

        for (row, provider, name, model) in cases {
            let error = row.verify_binding(provider).expect_err("alias must fail");
            let message = error.to_string();
            assert!(message.contains(name), "{message}");
            assert!(message.contains(model), "{message}");
            assert!(message.contains("gmcli doctor"), "{message}");
        }

        let error = deployment("gm-echo-test", Some("OpenAI"), Some("gpt-5"))
            .verify_binding(AzureProvider::OpenAi)
            .expect_err("alias must fail");
        assert_eq!(
            error.to_string(),
            "Azure OpenAI deployment 'gm-echo-test' reports model 'gpt-5' (format 'OpenAI'). On the bound account, each Azure deployment must serve the model it is named after. This binding error takes the worker offline. Azure cannot rename a deployment. Delete 'gm-echo-test' and recreate it as 'gpt-5', matching case exactly, or delete it if gm does not need it. Then run `gmcli doctor`. See docs/foundry-setup.md."
        );
    }

    #[test]
    fn model_name_case_must_match_exactly() {
        for (name, model) in [("GPT-5.4", "gpt-5.4"), ("gpt-5.4", "GPT-5.4")] {
            let row = deployment(name, Some("OpenAI"), Some(model));
            assert!(row.verify_binding(AzureProvider::OpenAi).is_err());
        }
    }

    #[test]
    fn similar_model_names_must_match_exactly() {
        for model in ["gpt-5.4-mini", "gpt-5.4 ", "gpt-5.４"] {
            let row = deployment("gpt-5.4", Some("OpenAI"), Some(model));
            assert!(row.verify_binding(AzureProvider::OpenAi).is_err());
        }
    }

    #[test]
    fn model_name_and_format_are_required() {
        let missing_model = deployment("gpt-5.4", Some("OpenAI"), None);
        let missing_format = deployment("gpt-5.4", None, Some("gpt-5.4"));

        let model_error = missing_model
            .verify_binding(AzureProvider::OpenAi)
            .expect_err("model name is required")
            .to_string();
        assert!(model_error.contains("model '<missing>'"), "{model_error}");
        assert!(
            model_error
                .contains("recreate it from the intended model under that model's exact name"),
            "{model_error}"
        );
        let format_error = missing_format
            .verify_binding(AzureProvider::OpenAi)
            .expect_err("model format is required")
            .to_string();
        assert!(
            format_error.contains("format '<missing>'"),
            "{format_error}"
        );
        assert!(
            format_error.contains("model.format must be present"),
            "{format_error}"
        );
    }

    #[test]
    fn blank_arm_values_require_model_metadata() {
        for blank in ["", "  "] {
            let missing_name = deployment(blank, Some("OpenAI"), Some(blank));
            let error = missing_name
                .verify_binding(AzureProvider::OpenAi)
                .expect_err("blank model");
            assert!(error.to_string().contains("model '<missing>'"));
            for name in ["gpt-5", "alias"] {
                let missing_format = deployment(name, Some(blank), Some("gpt-5"));
                let error = missing_format
                    .verify_binding(AzureProvider::OpenAi)
                    .expect_err("blank format");
                assert!(error
                    .to_string()
                    .contains("ARM model.format must be present"));
            }
        }
    }

    #[test]
    fn binding_errors_escape_arm_control_characters() {
        let row = deployment("gm\necho", Some("OpenAI\r"), Some("gpt\t5"));
        let message = row
            .verify_binding(AzureProvider::OpenAi)
            .expect_err("model name differs")
            .to_string();

        assert!(!message.contains('\n'), "{message:?}");
        assert!(!message.contains('\r'), "{message:?}");
        assert!(!message.contains('\t'), "{message:?}");
        assert!(message.contains("gm\\necho"), "{message}");
        assert!(message.contains("gpt\\t5"), "{message}");
        assert!(message.contains("OpenAI\\r"), "{message}");
    }

    #[test]
    fn a_different_present_model_format_is_allowed_but_not_servable() {
        for format in ["Meta", "Mistral AI"] {
            let row = deployment("Llama-4-Maverick", Some(format), Some("Llama-4-Maverick"));
            assert!(matches!(
                row.verify_binding(AzureProvider::Foundry),
                Ok(DeploymentBinding::OtherModelFormat)
            ));
        }

        let row = deployment(
            "claude-zeta-9-9",
            Some("Anthropic"),
            Some("claude-zeta-9-9"),
        );
        assert!(matches!(
            row.verify_binding(AzureProvider::OpenAi),
            Ok(DeploymentBinding::OtherModelFormat)
        ));
    }

    #[test]
    fn format_must_match_the_adapter_exactly_to_be_servable() {
        for format in ["anthropic", "Anthropic "] {
            let row = deployment("claude-zeta-9-9", Some(format), Some("claude-zeta-9-9"));
            assert!(matches!(
                row.verify_binding(AzureProvider::Foundry),
                Ok(DeploymentBinding::OtherModelFormat)
            ));
        }
    }

    #[test]
    fn empty_accounts_pass_and_an_alias_fails_binding_validation() {
        for provider in [AzureProvider::OpenAi, AzureProvider::Foundry] {
            assert!(crate::binding::assert_deployment_bindings(provider, &[]).is_ok());
        }

        let honest = arm_deployment("gpt-99-future", "OpenAI", "gpt-99-future");
        assert!(crate::binding::assert_deployment_bindings(
            AzureProvider::OpenAi,
            std::slice::from_ref(&honest)
        )
        .is_ok());

        let deployments = [honest, arm_deployment("gm-echo-test", "OpenAI", "gpt-5")];
        assert!(
            crate::binding::assert_deployment_bindings(AzureProvider::OpenAi, &deployments)
                .is_err()
        );
    }
}
