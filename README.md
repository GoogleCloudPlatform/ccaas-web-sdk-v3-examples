# Examples for Google CCaaS Web SDK (v3)

This repository includes a selection of example implementations of the Google CCaaS Web SDK v3. Full documentation for the web SDK can be found in the [Google CCaaS documentation](https://cloud.google.com/contact-center/ccai-platform/docs/web-sdk-v3-guide).

## Security notice

`app.js` is a local demo server only. Its `/auth/token` and `/auth/custom_data`
routes sign JWTs with your `COMPANY_SECRET` for any caller that can reach them,
so the server binds to `127.0.0.1` by default. The signing routes accept only
the identity fields and the `customData` entries (`label`, `value`, and an
optional `type`) that the demos send, and they always set `iss`, `iat`, and
`exp` on the server.

The server also rejects requests whose `Host` header isn't `localhost`,
`127.0.0.1`, or the bind address. That check stops DNS-rebinding pages in a
browser; it isn't access control. If you set `DEMO_BIND_HOST` to an address
other machines can reach, any of them can get signed tokens, and the server
prints a warning when it starts.

Before you reuse this code outside local development:

- Put a real authentication or session check in front of the signing routes
  (see `requireAuthenticatedUser` in `app.js`).
- Derive the user identity and any signed custom data on the server from that
  session. Don't sign values the browser sends you.

## Run dev server

To run the development server, follow these steps:

Node.js version 20.6 or greater is required. 

1. Install all the requirements:

   ```
   npm install
   ```

2. Copy `.env.example` to `.env`:

   ```
   cp .env.example .env
   ```

   Update `.env` file with correct values:
   
   - **CCAAS_HOST=**: Should be set to the hostname of your CCaaS tenant without the https:// or the trailing /, for example myccaas-1234.uc1.ccaiplatform.com
   - **COMPANY_ID=**: This is the Company ID that can be found by signing into your CCaaS portal and navigating to Developer Settings -> Company Key & Secret Code -> Company Key.
   - **COMPANY_SECRET=**: This is the Company Secret Code that can be found by signing into your CCaaS portal and navigating to Developer Settings -> Company Key & Secret Code -> Company Secret Code.

   Note: You can optionally add the ***`PORT=`*** value to the `.env` file to specify an alternative port number, otherwise the default port `3000` will be used. To listen on an address other than `127.0.0.1`, add `DEMO_BIND_HOST=`, but read the [Security notice](#security-notice) first.
    
3. Start dev server:

    ```
    npm start
    ```
    
## Available demos

### Basic demo

`basic.html` includes a demonstration of basic usage of the CCaaS web SDK. It provides an example of how to invoke the SDK to start a basic chat conversation.

### Custom widget name

`custom-name.html` provides a demonstration on how to customize the name of the SDK widget. In this example, the widget name is set to `__NAME__` which is then displayed in the heading of the chat widget upon launching.

### Event listener

`event-listeners.html` is an example of how to listen for web SDK events. In this example we listen for the `ready`, `visible` and `chat.message` events. When they occur we generate a console log entry.

### Menu key

`menu-key.html` is an example of how to set the initial menu that the chat should start with. 

### Accent color

`accent-color.html` provides the ability to change the accent color of the widget.

### CSS variables

`css-variables.html` is an example of how to set specific CSS values within the web SDK widget.

### Unsigned custom data

`unsigned-custom-data.html` demonstrates how to pass data into the web SDK. These values are provided through the custom data object and are unsigned. This does not typically include PII.

### Signed custom data

`signed-custom-data.html` provides an example of how to pass data into the web SDK that is signed. These values are passed in custom data and typically contain sensitive information.

### Chat transfer

`external-chatbot-transfer.html` see how to seamlessly transfer users from an external chatbot environment to the widget for live agent assistance or specialized support.



