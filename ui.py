import streamlit as st
from main import analyze_company_security

st.set_page_config(page_title="Cyber Intelligence Platform")

st.title("Cyber Intelligence Platform")
st.markdown("Enter a company name to analyze security posture")

# Initialize chat history
if "messages" not in st.session_state:
    st.session_state.messages = []

# Display chat history
for message in st.session_state.messages:
    with st.chat_message(message["role"]):
        st.markdown(message["content"])

# Chat input
if prompt := st.chat_input("Enter company name (e.g., Acme Corporation)"):
    # Add user message
    st.session_state.messages.append({"role": "user", "content": prompt})
    with st.chat_message("user"):
        st.markdown(prompt)

    # Generate response
    with st.chat_message("assistant"):
        with st.spinner("Analyzing security posture..."):
            try:
                result = analyze_company_security(prompt)
                st.markdown(result)
                st.session_state.messages.append({"role": "assistant", "content": result})
            except Exception as e:
                error_msg = f"Error: {str(e)}"
                st.error(error_msg)
                st.session_state.messages.append({"role": "assistant", "content": error_msg})

# Sidebar
with st.sidebar:
    st.header("About")
    st.info("This tool analyzes company security posture using public data sources.")

    if st.button("Clear Chat"):
        st.session_state.messages = []
        st.rerun()