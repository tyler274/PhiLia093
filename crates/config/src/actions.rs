use serde::{Deserialize, Serialize};

/// Configuration for the chainload action.
pub mod chainload;

/// Configuration for the edera action.
pub mod edera;

/// Configuration for the stubless linux-direct action.
pub mod linux_direct;

/// Configuration for the multiboot2 action.
pub mod multiboot2;

/// Configuration for the print action.
pub mod print;

/// Declares an action that philia093 can execute.
/// Actions allow configuring philia093's internal runtime mechanisms with values
/// that you can specify via other concepts.
///
/// Actions are the main work that PhiLia093 gets done, like booting Linux.
#[derive(Serialize, Deserialize, Debug, Default, Clone)]
pub struct ActionDeclaration {
    /// Chainload to another EFI application.
    /// This allows you to load any EFI application, either to boot an operating system
    /// or to perform more EFI actions and return to philia093.
    #[serde(default)]
    pub chainload: Option<chainload::ChainloadConfiguration>,
    /// Print a string to the EFI console.
    #[serde(default)]
    pub print: Option<print::PrintConfiguration>,
    /// Boot the Edera hypervisor and the root operating system.
    /// This action is an extension on top of the Xen EFI stub that
    /// is specific to Edera.
    #[serde(default, rename = "edera")]
    pub edera: Option<edera::EderaConfiguration>,
    /// Boot a Linux kernel directly without an EFI stub (`DAB-1098`).
    #[serde(default, rename = "linux-direct")]
    pub linux_direct: Option<linux_direct::LinuxDirectConfiguration>,
    /// Boot a Multiboot2-compliant kernel image (`DAB-1097`).
    #[serde(default)]
    pub multiboot2: Option<multiboot2::Multiboot2Configuration>,
}
