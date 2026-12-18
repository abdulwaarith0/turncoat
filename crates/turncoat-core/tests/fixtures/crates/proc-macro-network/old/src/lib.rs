use proc_macro::TokenStream;

#[proc_macro_derive(Tiny)]
pub fn derive(input: TokenStream) -> TokenStream {
    expand::expand(input)
}

mod expand;
