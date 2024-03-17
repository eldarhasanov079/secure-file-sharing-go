package client

// CS 161 Project 2

// Only the following imports are allowed! ANY additional imports
// may break the autograder!
// - bytes
// - encoding/hex
// - encoding/json
// - errors
// - fmt
// - github.com/cs161-staff/project2-userlib
// - github.com/google/uuid
// - strconv
// - strings

import (
	"encoding/json"

	userlib "github.com/cs161-staff/project2-userlib"
	"github.com/google/uuid"

	// hex.EncodeToString(...) is useful for converting []byte to string

	// Useful for string manipulation

	// Useful for formatting strings (e.g. `fmt.Sprintf`).
	"fmt"

	// Useful for creating new error messages to return using errors.New("...")
	"errors"

	// Optional.
	_ "strconv"
)

// This serves two purposes: it shows you a few useful primitives,
// and suppresses warnings for imports not being used. It can be
// safely deleted!
func someUsefulThings() {

	// Creates a random UUID.
	randomUUID := uuid.New()

	// Prints the UUID as a string. %v prints the value in a default format.
	// See https://pkg.go.dev/fmt#hdr-Printing for all Golang format string flags.
	userlib.DebugMsg("Random UUID: %v", randomUUID.String())

	// Creates a UUID deterministically, from a sequence of bytes.
	hash := userlib.Hash([]byte("user-structs/alice"))
	deterministicUUID, err := uuid.FromBytes(hash[:16])
	if err != nil {
		// Normally, we would `return err` here. But, since this function doesn't return anything,
		// we can just panic to terminate execution. ALWAYS, ALWAYS, ALWAYS check for errors! Your
		// code should have hundreds of "if err != nil { return err }" statements by the end of this
		// project. You probably want to avoid using panic statements in your own code.
		panic(errors.New("An error occurred while generating a UUID: " + err.Error()))
	}
	userlib.DebugMsg("Deterministic UUID: %v", deterministicUUID.String())

	// Declares a Course struct type, creates an instance of it, and marshals it into JSON.
	type Course struct {
		name      string
		professor []byte
	}

	course := Course{"CS 161", []byte("Nicholas Weaver")}
	courseBytes, err := json.Marshal(course)
	if err != nil {
		panic(err)
	}

	userlib.DebugMsg("Struct: %v", course)
	userlib.DebugMsg("JSON Data: %v", courseBytes)

	// Generate a random private/public keypair.
	// The "_" indicates that we don't check for the error case here.
	var pk userlib.PKEEncKey
	var sk userlib.PKEDecKey
	pk, sk, _ = userlib.PKEKeyGen()
	userlib.DebugMsg("PKE Key Pair: (%v, %v)", pk, sk)

	// Here's an example of how to use HBKDF to generate a new key from an input key.
	// Tip: generate a new key everywhere you possibly can! It's easier to generate new keys on the fly
	// instead of trying to think about all of the ways a key reuse attack could be performed. It's also easier to
	// store one key and derive multiple keys from that one key, rather than
	originalKey := userlib.RandomBytes(16)
	derivedKey, err := userlib.HashKDF(originalKey, []byte("mac-key"))
	if err != nil {
		panic(err)
	}
	userlib.DebugMsg("Original Key: %v", originalKey)
	userlib.DebugMsg("Derived Key: %v", derivedKey)

	// A couple of tips on converting between string and []byte:
	// To convert from string to []byte, use []byte("some-string-here")
	// To convert from []byte to string for debugging, use fmt.Sprintf("hello world: %s", some_byte_arr).
	// To convert from []byte to string for use in a hashmap, use hex.EncodeToString(some_byte_arr).
	// When frequently converting between []byte and string, just marshal and unmarshal the data.
	//
	// Read more: https://go.dev/blog/strings

	// Here's an example of string interpolation!
	_ = fmt.Sprintf("%s_%d", "file", 1)
}

// This is the type definition for the User struct.
// A Go struct is like a Python or Java class - it can have attributes
// (e.g. like the Username attribute) and methods (e.g. like the StoreFile method below).
type User struct {
	Username     string
	User_uuid    userlib.UUID
	UsernameHash []byte
	UserPWDhash  []byte
	UserPrK1     []byte // PK1 and PrK1 are created to encrypt and decrypt symmetric key
	UserPrK2     []byte // PK2 and PrK2 are created to encrypt and decrypt invitations to other users
	UserPrK3     []byte

	// You can add other attributes here if you want! But note that in order for attributes to
	// be included when this struct is serialized to/from JSON, they must be capitalized.
	// On the flipside, if you have an attribute that you want to be able to access from
	// this struct's methods, but you DON'T want that value to be included in the serialized value
	// of this struct that's stored in datastore, then you can use a "private" variable (e.g. one that
	// begins with a lowercase letter).
}

// NOTE: The following methods have toy (insecure!) implementations.

func InitUser(username string, password string) (userdataptr *User, err error) {
	var userdata User
	userdataptr = &userdata
	var PK1, PK2, PK3 userlib.PKEEncKey
	var PR1, PR2, PR3 userlib.PKEDecKey
	var SmK []byte
	var user_uuid userlib.UUID
	var er error
	var leng uint32
	leng = 16
	er = errors.New("Username already exists")
	userdata.Username = username
	userdata.UsernameHash = userlib.Hash([]byte(username))

	_, k1 := userlib.KeystoreGet(username + "1")
	_, k2 := userlib.KeystoreGet(username + "2")
	_, k3 := userlib.KeystoreGet(username + "3")

	if k1 == true && k2 == true && k3 == true {
		return nil, er
	}

	PK1, PR1, _ = userlib.PKEKeyGen()
	PK2, PR2, _ = userlib.PKEKeyGen()
	PK3, PR3, _ = userlib.PKEKeyGen()

	userdata.UserPWDhash = userlib.Argon2Key([]byte(password), []byte("odin"), leng)
	SmK = userlib.Argon2Key([]byte(password), []byte("dva"), leng)
	userlib.KeystoreSet(username+"1", PK1)
	userlib.KeystoreSet(username+"2", PK2)
	userlib.KeystoreSet(username+"3", PK3)

	mashalKey1, _ := json.Marshal(PR1)
	mashalKey2, _ := json.Marshal(PR2)
	mashalKey3, _ := json.Marshal(PR3)

	//mashalUUID, _ := json.Marshal(PK1)

	userdata.UserPrK1 = userlib.SymEnc(SmK, userlib.RandomBytes(16), mashalKey1)
	userdata.UserPrK2 = userlib.SymEnc(SmK, userlib.RandomBytes(16), mashalKey2)
	userdata.UserPrK3 = userlib.SymEnc(SmK, userlib.RandomBytes(16), mashalKey3)

	//hmacval, _ := userlib.HMACEval(mashalUUID, []byte(username))
	hash := userlib.Hash([]byte(username))
	user_uuid, err = uuid.FromBytes(hash[:16])
	userdata.User_uuid = user_uuid
	if err != nil {
		// Normally, we would `return err` here. But, since this function doesn't return anything,
		// we can just panic to terminate execution. ALWAYS, ALWAYS, ALWAYS check for errors! Your
		// code should have hundreds of "if err != nil { return err }" statements by the end of this
		// project. You probably want to avoid using panic statements in your own code.
		panic(errors.New("An error occurred while generating a UUID: " + err.Error()))
	}
	userlib.DebugMsg("Deterministic UUID: %v", user_uuid.String())

	userstruct, _ := json.Marshal(userdata)
	userlib.DatastoreSet(user_uuid, userstruct)
	userdata.UserPrK1 = mashalKey1
	userdata.UserPrK2 = mashalKey2
	userdata.UserPrK3 = mashalKey3

	return &userdata, nil
}

func GetUser(username string, password string) (userdataptr *User, err error) {
	var userdata User
	userdataptr = &userdata
	var er1, er2 error
	var leng uint32
	leng = 16
	//var PK1 userlib.PKEEncKey

	var unmarshalledUser []byte

	er1 = errors.New("Username invalid")
	er2 = errors.New("Password invalid")

	_, k1 := userlib.KeystoreGet(username + "1")
	_, k2 := userlib.KeystoreGet(username + "2")
	_, k3 := userlib.KeystoreGet(username + "3")

	if k1 == false && k2 == false && k3 == false {
		return nil, er1
	}

	//userdata.Username = username

	hash := userlib.Hash([]byte(username))
	user_uuid, err := uuid.FromBytes(hash[:16])
	if err != nil {
		// Normally, we would `return err` here. But, since this function doesn't return anything,
		// we can just panic to terminate execution. ALWAYS, ALWAYS, ALWAYS check for errors! Your
		// code should have hundreds of "if err != nil { return err }" statements by the end of this
		// project. You probably want to avoid using panic statements in your own code.
		panic(errors.New("An error occurred while generating a UUID: " + err.Error()))
	}
	userlib.DebugMsg("Deterministic UUID: %v", user_uuid.String())

	unmarshalledUser, _ = userlib.DatastoreGet(user_uuid)

	json.Unmarshal(unmarshalledUser, &userdata)

	pwd := userlib.Argon2Key([]byte(password), []byte("odin"), leng)
	if string(userdata.UserPWDhash) != string(pwd) {
		return nil, er2
	}

	SmK := userlib.Argon2Key([]byte(password), []byte("dva"), leng)

	userdata.UserPrK1 = userlib.SymDec(SmK, userdata.UserPrK1)
	userdata.UserPrK2 = userlib.SymDec(SmK, userdata.UserPrK2)
	userdata.UserPrK3 = userlib.SymDec(SmK, userdata.UserPrK3)
	return userdataptr, nil

}

type File struct {
	Owner       string
	Filehash    []byte
	ListOfUsers userlib.UUID
	ContentPntr userlib.UUID //start of linked list
	AppendPntr  userlib.UUID //end of linked list
}

type Invitation struct {
	SymKeyUUID userlib.UUID
	FileUUID   userlib.UUID
}

type ContentNode struct {
	ContentBytes []byte
	NextNode     userlib.UUID
}

func (userdata *User) StoreFile(filename string, content []byte) (err error) {

	var invite Invitation
	var file File
	var NodeC ContentNode
	var PK1 userlib.PKEEncKey
	PK1, _ = userlib.KeystoreGet(userdata.Username + "1")

	// Define the UUID to place invitation to
	FilenameUser := userlib.Hash([]byte(filename + string(userdata.UsernameHash)))
	uuid_invite, err := uuid.FromBytes(FilenameUser[:16])
	if err != nil {
		return err
	}

	// Generating random UUIDs
	invite.SymKeyUUID = uuid.New()
	invite.FileUUID = uuid.New()

	// Create random symmetric key
	SymKey := userlib.RandomBytes(16)
	EncryptedSymKey, _ := userlib.PKEEnc(PK1, SymKey)
	EcnryptedSymKeyMarshal, _ := json.Marshal(EncryptedSymKey)
	userlib.DatastoreSet(invite.SymKeyUUID, EcnryptedSymKeyMarshal)

	// Defining the File Struct Instance
	file.AppendPntr = uuid.New()
	file.ContentPntr = uuid.New()
	file.Filehash = userlib.Hash([]byte(filename))
	file.ListOfUsers = uuid.New()
	file.Owner = userdata.Username
	FileMarshalled, _ := json.Marshal(file)
	EncryptedFile := userlib.SymEnc(SymKey, userlib.RandomBytes(16), FileMarshalled)
	EncryptedFile, _ = json.Marshal(EncryptedFile)
	userlib.DatastoreSet(invite.FileUUID, EncryptedFile)

	// Filling out the Content Pointer
	//contentBytes, err := json.Marshal(content)
	//if err != nil {
	//	return err
	//}
	NodeC.ContentBytes = content
	NodeC.NextNode = file.AppendPntr
	NodeContent, _ := json.Marshal(NodeC)
	userlib.DatastoreSet(file.ContentPntr, NodeContent)

	// Storing the Invite struct on Data Stor
	InviteFile, _ := json.Marshal(invite)
	userlib.DatastoreSet(uuid_invite, InviteFile)

	return
}

func (userdata *User) AppendToFile(filename string, content []byte) error {

	///////////////////////////////////////////////////////
	//storageKey, err := uuid.FromBytes(userlib.Hash([]byte(filename + userdata.Username))[:16])

	// Define the UUID to get invitation from
	FilenameUser := userlib.Hash([]byte(filename + string(userdata.UsernameHash)))
	uuid_invite, err := uuid.FromBytes(FilenameUser[:16])

	// RETRIEVING THE INVITATION
	// Gets marshalled invite struct
	inviteMarshalled, _ := userlib.DatastoreGet(uuid_invite)

	//if errorUUID != false {
	//	panic(errors.New("An error occurred while getting the UUID for invitation: " + err.Error()))
	//}

	if err != nil {
		return err
	}

	var invite Invitation
	json.Unmarshal(inviteMarshalled, &invite)

	r1 := invite.SymKeyUUID //UUID of symmetric key
	r2 := invite.FileUUID   //UUID of file struct

	// RETRIEVING THE SYMMETRIC KEY
	smkMarshalled, _ := userlib.DatastoreGet(r1)

	//if errorUUID != false {
	//	panic(errors.New("An error occurred while getting the UUID of Symmetric Key: " + err.Error()))
	//}

	// Retrieving SmK and performing Assymetric Decryption
	var smk []byte
	json.Unmarshal(smkMarshalled, &smk)
	var secretKey userlib.PKEDecKey
	json.Unmarshal(userdata.UserPrK1, &secretKey)
	smk, _ = userlib.PKEDec(secretKey, smk)

	// RETRIEVING THE FILE STRUCT
	fileStructMarshalled, _ := userlib.DatastoreGet(r2)

	//if errorUUID != false {
	//	panic(errors.New("An error occurred while getting the UUID of File: " + err.Error()))
	//}

	// Retrieving the file struct and performing Symmetric Decryption
	var fileStruct []byte
	json.Unmarshal(fileStructMarshalled, &fileStruct)
	file := userlib.SymDec(smk, fileStruct)
	var fileFinal File
	json.Unmarshal(file, &fileFinal)

	// Saving pointers from the acquired file
	appendPntr := fileFinal.AppendPntr

	///////////////////////////////////

	var NodeAppend ContentNode
	NodeAppend.ContentBytes = content
	NodeAppend.NextNode = uuid.New()
	fileFinal.AppendPntr = NodeAppend.NextNode

	AppendMarshalled, _ := json.Marshal(NodeAppend)
	userlib.DatastoreSet(appendPntr, AppendMarshalled)
	FileMarshalled, _ := json.Marshal(fileFinal)
	EncryptedFile := userlib.SymEnc(smk, userlib.RandomBytes(16), FileMarshalled)
	EncryptedFile, _ = json.Marshal(EncryptedFile)
	userlib.DatastoreSet(invite.FileUUID, EncryptedFile)

	return nil

}

func (userdata *User) LoadFile(filename string) (content []byte, err error) {
	///////////////////////////////////////////////////////
	// Define the UUID to get invitation from
	FilenameUser := userlib.Hash([]byte(filename + string(userdata.UsernameHash)))
	uuid_invite, err := uuid.FromBytes(FilenameUser[:16])

	// RETRIEVING THE INVITATION
	// Gets marshalled invite struct
	inviteMarshalled, _ := userlib.DatastoreGet(uuid_invite)

	//if errorUUID != false {
	//	panic(errors.New("An error occurred while getting the UUID for invitation: " + err.Error()))
	//}

	if err != nil {
		return nil, err
	}

	var invite Invitation
	json.Unmarshal(inviteMarshalled, &invite)

	r1 := invite.SymKeyUUID //UUID of symmetric key
	r2 := invite.FileUUID   //UUID of file struct

	// RETRIEVING THE SYMMETRIC KEY
	smkMarshalled, _ := userlib.DatastoreGet(r1)

	//if errorUUID != false {
	//	panic(errors.New("An error occurred while getting the UUID of Symmetric Key: " + err.Error()))
	//}

	// Retrieving SmK and performing Assymetric Decryption
	var smk []byte
	json.Unmarshal(smkMarshalled, &smk)
	var secretKey userlib.PKEDecKey
	json.Unmarshal(userdata.UserPrK1, &secretKey)
	smk, _ = userlib.PKEDec(secretKey, smk)

	// RETRIEVING THE FILE STRUCT
	fileStructMarshalled, _ := userlib.DatastoreGet(r2)

	//if errorUUID != false {
	//	panic(errors.New("An error occurred while getting the UUID of File: " + err.Error()))
	//}

	// Retrieving the file struct and performing Symmetric Decryption
	var fileStruct []byte
	json.Unmarshal(fileStructMarshalled, &fileStruct)
	file := userlib.SymDec(smk, fileStruct)
	var fileFinal File
	json.Unmarshal(file, &fileFinal)

	// Saving pointers from the acquired file
	contentPntr := fileFinal.ContentPntr
	appendPntr := fileFinal.AppendPntr
	var initialReadNode ContentNode
	var initialContent []byte
	//var secondNodeUUID userlib.UUID
	initialReadNodeMarshalled, _ := userlib.DatastoreGet(contentPntr)
	json.Unmarshal(initialReadNodeMarshalled, &initialReadNode)

	initialContent = initialReadNode.ContentBytes
	//secondNodeUUID = initialReadNode.NextNode

	totalContent := initialContent

	current := initialReadNode.NextNode
	for {
		if current == appendPntr {
			break
		}
		sliceMarshalled, _ := userlib.DatastoreGet(current)
		var slice ContentNode
		json.Unmarshal(sliceMarshalled, &slice)
		nodeContent := slice.ContentBytes
		totalContent = append(totalContent, nodeContent...)
		current = slice.NextNode
	}

	return totalContent, err
}

func (userdata *User) CreateInvitation(filename string, recipientUsername string) (
	invitationPtr uuid.UUID, err error) {

	// Define the UUID to get invitation from
	FilenameUser := userlib.Hash([]byte(filename + string(userdata.UsernameHash)))
	uuid_invite, err := uuid.FromBytes(FilenameUser[:16])

	// RETRIEVING THE INVITATION
	// Gets marshalled invite struct
	inviteMarshalled, _ := userlib.DatastoreGet(uuid_invite)

	//if errorUUID != false {
	//	panic(errors.New("An error occurred while getting the UUID for invitation: " + err.Error()))
	//}

	var invite Invitation
	json.Unmarshal(inviteMarshalled, &invite)

	r1 := invite.SymKeyUUID //UUID of symmetric key
	r2 := invite.FileUUID   //UUID of file struct

	// RETRIEVING THE SYMMETRIC KEY
	smkMarshalled, _ := userlib.DatastoreGet(r1)

	// Retrieving SmK and performing Assymetric Decryption
	var smk []byte
	json.Unmarshal(smkMarshalled, &smk)
	var secretKey userlib.PKEDecKey
	json.Unmarshal(userdata.UserPrK1, &secretKey)
	smk, _ = userlib.PKEDec(secretKey, smk)

	// Prepare the invitation for Target User
	//smk, _ = userlib.PKEDec(secretKey, smk)

	var inviteForTarget Invitation
	var PK1 userlib.PKEEncKey
	PK1, _ = userlib.KeystoreGet(recipientUsername + "1")

	// Define the UUID to place invitation to
	invitationPtr = uuid.New()
	// if err != nil {
	// 	return err
	// }

	// Generating random UUIDs
	inviteForTarget.SymKeyUUID = uuid.New()
	inviteForTarget.FileUUID = r2

	// Create random symmetric key
	SymKey := smk
	EncryptedSymKey, _ := userlib.PKEEnc(PK1, SymKey)
	EcnryptedSymKeyMarshal, _ := json.Marshal(EncryptedSymKey)
	userlib.DatastoreSet(inviteForTarget.SymKeyUUID, EcnryptedSymKeyMarshal)

	invitationMarshalled, _ := json.Marshal(inviteForTarget)
	userlib.DatastoreSet(invitationPtr, invitationMarshalled)

	return invitationPtr, nil
}

func (userdata *User) AcceptInvitation(senderUsername string, invitationPtr uuid.UUID, filename string) error {

	//FilenameUser := userlib.Hash([]byte(filename + string(userdata.UsernameHash)))
	uuid_invite := invitationPtr

	// RETRIEVING THE INVITATION
	// Gets marshalled invite struct
	inviteMarshalled, _ := userlib.DatastoreGet(uuid_invite)

	//if errorUUID != false {
	//	panic(errors.New("An error occurred while getting the UUID for invitation: " + err.Error()))
	//}

	// if err != nil {
	// 	return nil, err
	// }

	var invite Invitation
	json.Unmarshal(inviteMarshalled, &invite)

	r1 := invite.SymKeyUUID //UUID of symmetric key
	r2 := invite.FileUUID   //UUID of file struct

	FilenameUser := userlib.Hash([]byte(filename + string(userdata.UsernameHash)))
	uuid_invite, _ = uuid.FromBytes(FilenameUser[:16])

	invite.SymKeyUUID = r1
	invite.FileUUID = r2
	// Storing the Invite struct on Data Store
	InviteFile, _ := json.Marshal(invite)
	userlib.DatastoreSet(uuid_invite, InviteFile)

	return nil
}

func (userdata *User) RevokeAccess(filename string, recipientUsername string) error {
	return nil
}
