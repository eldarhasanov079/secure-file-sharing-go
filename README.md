# Secure File Sharing in Go

An end-to-end encrypted file storage and sharing system implemented in Go.
The project focuses on confidentiality and integrity in an untrusted datastore model,
including multi-user sharing and access revocation.

## Features

- user registration and authentication
- encrypted file storage and append
- secure invitation-based sharing
- delegated re-sharing
- access revocation with consistency guarantees
- tamper-resistance checks across stored metadata and content

## Project Structure

- `client/client.go` - core implementation
- `client/client_unittest.go` - unit tests for helper/internal behavior
- `client_test/client_test.go` - integration and adversarial tests

## Running Tests

Run all tests from the repository root:

```bash
go test ./...
```

Or run only the integration suite:

```bash
go test -v ./client_test
```
