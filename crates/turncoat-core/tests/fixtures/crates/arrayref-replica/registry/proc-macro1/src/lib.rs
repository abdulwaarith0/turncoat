//! Inert replica: a proc-macro crate named like proc-macro2.

use proc_macro::TokenStream;

#[proc_macro]
pub fn noop(input: TokenStream) -> TokenStream {
    input
}
