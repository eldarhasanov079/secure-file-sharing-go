package client

// CS 161 Project 2
// hello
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
	UserSignKey  []byte
	Signature    []byte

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
	var PK1, PK2 userlib.PKEEncKey
	var PR1, PR2 userlib.PKEDecKey
	var SK userlib.DSSignKey
	var VK userlib.DSVerifyKey
	var SmK []byte
	var user_uuid userlib.UUID
	var er error
	var leng uint32
	leng = 16
	er = errors.New("Username already exists")
	userdata.Username = username
	userdata.UsernameHash = userlib.Hash([]byte(username))

	if username == "" {
		return nil, errors.New("Empty username")
	}

	_, k1 := userlib.KeystoreGet(username + "1")
	_, k2 := userlib.KeystoreGet(username + "2")
	_, k3 := userlib.KeystoreGet(username + "3")

	if k1 == true && k2 == true && k3 == true {
		return nil, er
	}

	PK1, PR1, er = userlib.PKEKeyGen()
	if er != nil {
		return nil, er
	}
	PK2, PR2, er = userlib.PKEKeyGen()
	if er != nil {
		return nil, er
	}
	SK, VK, er = userlib.DSKeyGen()
	if er != nil {
		return nil, er
	}

	userdata.UserPWDhash = userlib.Argon2Key([]byte(password), []byte("Kazakhstan"), leng)
	SmK = userlib.Argon2Key([]byte(password), []byte("Azerbaijan"), leng)
	userlib.KeystoreSet(username+"1", PK1)
	userlib.KeystoreSet(username+"2", PK2)
	userlib.KeystoreSet(username+"3", VK)

	mashalKey1, er := json.Marshal(PR1)
	if er != nil {
		return nil, er
	}
	mashalKey2, er := json.Marshal(PR2)
	if er != nil {
		return nil, er
	}
	mashalKey3, er := json.Marshal(SK)
	if er != nil {
		return nil, er
	}

	//mashalUUID, _ := json.Marshal(PK1)

	userdata.UserPrK1 = userlib.SymEnc(SmK, userlib.RandomBytes(16), mashalKey1)
	userdata.UserPrK2 = userlib.SymEnc(SmK, userlib.RandomBytes(16), mashalKey2)
	userdata.UserSignKey = userlib.SymEnc(SmK, userlib.RandomBytes(16), mashalKey3)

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

	var signatureBytes []byte
	signatureBytes = []byte(username + string(userdata.UserPWDhash) + string(userdata.UsernameHash) + userdata.User_uuid.String())
	userdata.Signature, er = userlib.DSSign(SK, signatureBytes)
	if er != nil {
		return nil, er
	}

	userstruct, er := json.Marshal(userdata)
	if er != nil {
		return nil, er
	}
	userlib.DatastoreSet(user_uuid, userstruct)
	userdata.UserPrK1 = mashalKey1
	userdata.UserPrK2 = mashalKey2
	userdata.UserSignKey = mashalKey3

	return &userdata, nil
}

func GetUser(username string, password string) (userdataptr *User, err error) {
	var userdata User
	userdataptr = &userdata
	var er1, er2 error
	var leng uint32
	var not_ok bool
	leng = 16
	//var PK1 userlib.PKEEncKey

	var unmarshalledUser []byte

	er1 = errors.New("Username invalid")
	er2 = errors.New("Password invalid")

	_, k1 := userlib.KeystoreGet(username + "1")
	_, k2 := userlib.KeystoreGet(username + "2")
	VK, k3 := userlib.KeystoreGet(username + "3")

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

	unmarshalledUser, not_ok = userlib.DatastoreGet(user_uuid)
	if not_ok != true {
		return nil, errors.New("something happened")
	}

	json.Unmarshal(unmarshalledUser, &userdata)

	pwd := userlib.Argon2Key([]byte(password), []byte("Kazakhstan"), leng)
	if string(userdata.UserPWDhash) != string(pwd) {
		return nil, er2
	}

	var signatureBytes []byte
	signatureBytes = []byte(username + string(userdata.UserPWDhash) + string(userdata.UsernameHash) + user_uuid.String())

	if userlib.DSVerify(VK, signatureBytes, userdata.Signature) != nil {
		return nil, errors.New("Users have been swaped")
	}
	SmK := userlib.Argon2Key([]byte(password), []byte("Azerbaijan"), leng)

	userdata.UserPrK1 = userlib.SymDec(SmK, userdata.UserPrK1)
	userdata.UserPrK2 = userlib.SymDec(SmK, userdata.UserPrK2)
	userdata.UserSignKey = userlib.SymDec(SmK, userdata.UserSignKey)
	return userdataptr, nil

}

type File struct {
	Owner       string
	Sig         []byte
	ListOfUsers userlib.UUID
	ContentPntr userlib.UUID //start of linked list
	AppendPntr  userlib.UUID //end of linked list
	AppendIndex int
	Root        userlib.UUID
}

type FileContainer struct {
	FileMarshalled []byte
	FileSign       []byte
	LastEditor     string
	Signature      []byte
}

type Invitation struct {
	SymKeyUUID userlib.UUID
	FileUUID   userlib.UUID
	InvSign    []byte
	Location   userlib.UUID
}

type ContentNode struct {
	ContentBytes []byte
	NextNode     userlib.UUID
	Index        int
}

type NodeContainer struct {
	NodeMarshalled  []byte
	NodeSign        []byte
	CreatorUsername string
	Location        userlib.UUID
}

type Pair struct {
	SymKeyUUIDp userlib.UUID
	FileUUIDp   userlib.UUID
}

func (userdata *User) StoreFile(filename string, content []byte) (err error) {

	var invite Invitation
	var pair Pair
	var fileCon FileContainer
	var NodeCon NodeContainer
	var file File
	var NodeC ContentNode
	var PK1 userlib.PKEEncKey
	var SK userlib.DSSignKey
	var not_ok bool
	var er_gen, er error
	er_gen = errors.New("something happened")
	PK1, not_ok = userlib.KeystoreGet(userdata.Username + "1")
	if not_ok != true {
		return er_gen
	}
	json.Unmarshal(userdata.UserSignKey, &SK)

	// Define the UUID to place invitation to
	FilenameUser := userlib.Hash([]byte(filename + string(userdata.UsernameHash) + string(userdata.UsernameHash)))
	uuid_invite, err := uuid.FromBytes(FilenameUser[:16])
	if err != nil {
		return err
	}

	// Generating random UUIDs
	invite.SymKeyUUID = uuid.New()
	invite.FileUUID = uuid.New()
	pair.FileUUIDp = invite.FileUUID
	pair.SymKeyUUIDp = invite.SymKeyUUID
	invite.Location = uuid_invite

	MarshalledPair, er := json.Marshal(pair)
	if er != nil {
		return er
	}
	invite.InvSign, er = userlib.DSSign(SK, MarshalledPair) // SIGNATURE 1
	if er != nil {
		return er
	}

	// Create random symmetric key
	SymKey := userlib.RandomBytes(16)
	EncryptedSymKey, er := userlib.PKEEnc(PK1, SymKey)
	if er != nil {
		return er
	}
	EcnryptedSymKeyMarshal, er := json.Marshal(EncryptedSymKey)
	if er != nil {
		return er
	}
	userlib.DatastoreSet(invite.SymKeyUUID, EcnryptedSymKeyMarshal)

	// Defining the File Struct Instance
	file.AppendPntr = uuid.New()
	file.ContentPntr = uuid.New()
	file.ListOfUsers = uuid.New()
	file.Owner = userdata.Username
	file.Sig, er = userlib.DSSign(SK, []byte(userdata.Username)) //SIGNATURE 2
	if er != nil {
		return er
	}
	file.AppendIndex = 1

	//Creating and storing FileShareNode
	var FileRootNode FileShareNode
	FileRootNode.Username = userdata.Username
	FileRootNode.Filename, er = userlib.PKEEnc(PK1, []byte(filename))
	if er != nil {
		return er
	}
	FileRootNode.Location = uuid.New()
	FileRootNode.ChildrenUUIDs = make([]userlib.UUID, 0)

	signatureBytes := []byte(FileRootNode.Location.String() + FileRootNode.Username + filename)
	FileRootNode.Signature, err = userlib.DSSign(SK, signatureBytes)
	if err != nil {
		return err
	}

	FileRootNodeMarshalled, er := json.Marshal(FileRootNode)
	if er != nil {
		return er
	}

	file.Root = FileRootNode.Location

	FileMarshalled, er := json.Marshal(file)
	if er != nil {
		return er
	}
	EncryptedFile := userlib.SymEnc(SymKey, userlib.RandomBytes(16), FileMarshalled)
	EncryptedFile, er = json.Marshal(EncryptedFile)
	if er != nil {
		return er
	}

	//Creation and storing of File Container
	fileCon.FileMarshalled = EncryptedFile
	fileCon.FileSign, er = userlib.DSSign(SK, fileCon.FileMarshalled) // SIGNATURE 3
	if er != nil {
		return er
	}
	fileCon.LastEditor = userdata.Username // ADDED EDITOR
	sig := []byte(invite.FileUUID.String())
	fileCon.Signature, er = userlib.DSSign(SK, sig)
	if er != nil {
		return er
	}
	fileConMarshalled, er := json.Marshal(fileCon)
	if er != nil {
		return er
	}
	userlib.DatastoreSet(invite.FileUUID, fileConMarshalled)

	// Filling out the Content Pointer
	NodeC.ContentBytes = content
	NodeC.NextNode = file.AppendPntr
	NodeC.Index = 0
	NodeContent, er := json.Marshal(NodeC)
	if er != nil {
		return er
	}
	NodeContentEncrypted := userlib.SymEnc(SymKey, userlib.RandomBytes(16), NodeContent) // Encrypt Node Content

	//Creation and storing of Node Container
	NodeCon.NodeMarshalled = NodeContentEncrypted
	NodeCon.NodeSign, er = userlib.DSSign(SK, NodeCon.NodeMarshalled) // SIGNATURE I
	if er != nil {
		return er
	}
	NodeCon.CreatorUsername = userdata.Username
	NodeCon.Location = file.ContentPntr

	nodeConMarshalled, er := json.Marshal(NodeCon)
	if er != nil {
		return er
	}

	userlib.DatastoreSet(file.ContentPntr, nodeConMarshalled)

	// Storing the Invite struct on Data Store
	InviteFile, er := json.Marshal(invite)
	if er != nil {
		return er
	}
	userlib.DatastoreSet(uuid_invite, InviteFile)

	userlib.DatastoreSet(FileRootNode.Location, FileRootNodeMarshalled) // WE NEED TO ENCRYPT HERE

	return
}

func (userdata *User) AppendToFile(filename string, content []byte) error {
	///////////////////////////////////////////////////////
	var er error
	err_gen := errors.New("something happened")
	// Define the UUID to get invitation from
	FilenameUser := userlib.Hash([]byte(filename + string(userdata.UsernameHash) + string(userdata.UsernameHash)))
	uuid_invite, err := uuid.FromBytes(FilenameUser[:16])
	if err != nil {
		return err
	}

	// RETRIEVING THE INVITATION
	// Gets marshalled invite struct
	inviteMarshalled, not_ok := userlib.DatastoreGet(uuid_invite)

	if not_ok != true {
		return err_gen
	}

	var invite Invitation
	json.Unmarshal(inviteMarshalled, &invite)

	if uuid_invite.String() != invite.Location.String() {
		return errors.New("Invite Location changed")
	}

	r1 := invite.SymKeyUUID //UUID of symmetric key
	r2 := invite.FileUUID   //UUID of file struct

	// RETRIEVING THE SYMMETRIC KEY
	smkMarshalled, found := userlib.DatastoreGet(r1)

	if !found {
		return errors.New("DataStore get for r1 failed")
	}

	// Retrieving SmK and performing Assymetric Decryption
	var smk []byte
	json.Unmarshal(smkMarshalled, &smk)
	var secretKey userlib.PKEDecKey
	json.Unmarshal(userdata.UserPrK1, &secretKey)
	smk, er = userlib.PKEDec(secretKey, smk)

	if er != nil {
		return er
	}

	// RETRIEVING THE FILE STRUCT
	fileContainerMarshalled, found := userlib.DatastoreGet(r2)
	if !found {
		return errors.New("DataStore get for r2 failed")
	}
	var fileContainer FileContainer
	json.Unmarshal(fileContainerMarshalled, &fileContainer)
	fileStructMarshalled := fileContainer.FileMarshalled

	// Retrieving the file struct and performing Symmetric Decryption
	var fileStruct []byte
	json.Unmarshal(fileStructMarshalled, &fileStruct)
	file := userlib.SymDec(smk, fileStruct)
	var fileFinal File
	json.Unmarshal(file, &fileFinal)

	// Saving pointers from the acquired file
	var VK userlib.DSVerifyKey
	VK, found = userlib.KeystoreGet(fileFinal.Owner + "3")
	if !found {
		return errors.New("KeyStore get for SK failed")
	}

	// Saving pointers from the acquired file
	var VKmine userlib.DSVerifyKey
	VKmine, found = userlib.KeystoreGet(userdata.Username + "3")
	if !found {
		return errors.New("KeyStore get for SKmine failed")
	}

	var VKEditor userlib.DSVerifyKey
	VKEditor, found = userlib.KeystoreGet(fileContainer.LastEditor + "3")
	if !found {
		return errors.New("KeyStore get for LastEditor failed")
	}
	///////////////////    SIGNATURE
	if userlib.DSVerify(VK, []byte(r2.String()), fileContainer.Signature) != nil {
		return errors.New("Signature Failed (File container swapped)")
	}

	///////////////////    SIGNATURE 3 CHECK
	if userlib.DSVerify(VKEditor, []byte(fileContainer.FileMarshalled), fileContainer.FileSign) != nil {
		return errors.New("Signature 3 Failed (File container corrupt or garbage)")
	}

	////////////////////   SIGNATURE 2 CHECK
	if userlib.DSVerify(VK, []byte(fileFinal.Owner), fileFinal.Sig) != nil {
		return errors.New("Signature 2 Failed (File owner or file corrupt)")
	}

	//var VKrecipient userlib.DSVerifyKey /// ???????
	//VKrecipient, _ = userlib.KeystoreGet(userdata.Username + "3")

	///////////////////   SIGNATURE 1 CHECK
	var pair Pair
	pair.FileUUIDp = invite.FileUUID
	pair.SymKeyUUIDp = invite.SymKeyUUID
	MarshalledPair, er := json.Marshal(pair)
	if er != nil {
		return er
	}
	if userlib.DSVerify(VKmine, MarshalledPair, invite.InvSign) != nil {
		return errors.New("Signature 1 Failed (Invitation corrupt)")
	}

	appendPntr := fileFinal.AppendPntr

	///////////////////////////////////

	var NodeAppend ContentNode
	NodeAppend.ContentBytes = content
	NodeAppend.NextNode = uuid.New()
	NodeAppend.Index = fileFinal.AppendIndex
	AppendMarshalled, er := json.Marshal(NodeAppend)
	if er != nil {
		return er
	}
	AppendMarshalledEncrypted := userlib.SymEnc(smk, userlib.RandomBytes(16), AppendMarshalled)

	//Creation and storing of Node Container
	var NodeCon NodeContainer
	var SK userlib.DSSignKey
	json.Unmarshal(userdata.UserSignKey, &SK)
	NodeCon.NodeMarshalled = AppendMarshalledEncrypted
	NodeCon.NodeSign, er = userlib.DSSign(SK, NodeCon.NodeMarshalled) // SIGNATURE IV
	if er != nil {
		return er
	}
	NodeCon.CreatorUsername = userdata.Username
	NodeCon.Location = appendPntr
	nodeConMarshalled, er := json.Marshal(NodeCon)
	if er != nil {
		return er
	}
	userlib.DatastoreSet(appendPntr, nodeConMarshalled)

	///// HERE ADD CONTAINER AROUND THIS
	fileFinal.AppendPntr = NodeAppend.NextNode
	fileFinal.AppendIndex++
	FileMarshalled, er := json.Marshal(fileFinal)
	if er != nil {
		return er
	}
	EncryptedFile := userlib.SymEnc(smk, userlib.RandomBytes(16), FileMarshalled)
	EncryptedFileMarshalled, er := json.Marshal(EncryptedFile)
	if er != nil {
		return er
	}

	fileContainer.FileMarshalled = EncryptedFileMarshalled
	fileContainer.LastEditor = userdata.Username

	// CREATE NEW SIGNATURE
	fileContainer.FileSign, er = userlib.DSSign(SK, fileContainer.FileMarshalled) // SIGNATURE 3
	if er != nil {
		return er
	}
	fileConMarshalled, er := json.Marshal(fileContainer)
	if er != nil {
		return er
	}

	userlib.DatastoreSet(invite.FileUUID, fileConMarshalled)

	return nil

}

func (userdata *User) LoadFile(filename string) (content []byte, err error) {
	///////////////////////////////////////////////////////
	// Define the UUID to get invitation from
	var er error
	err_gen := errors.New("something happened")
	FilenameUser := userlib.Hash([]byte(filename + string(userdata.UsernameHash) + string(userdata.UsernameHash)))
	uuid_invite, err := uuid.FromBytes(FilenameUser[:16])
	if err != nil {
		return nil, err
	}

	// RETRIEVING THE INVITATION
	// Gets marshalled invite struct
	inviteMarshalled, found := userlib.DatastoreGet(uuid_invite)

	if found != true {
		return nil, err_gen
	}

	var invite Invitation
	json.Unmarshal(inviteMarshalled, &invite)

	if uuid_invite.String() != invite.Location.String() {
		return nil, errors.New("Invitation location changed")
	}

	r1 := invite.SymKeyUUID //UUID of symmetric key
	r2 := invite.FileUUID   //UUID of file struct

	if r1 == r2 {
		return nil, errors.New("This is garbage")
	}

	// RETRIEVING THE SYMMETRIC KEY
	smkMarshalled, found := userlib.DatastoreGet(r1)
	if !found {
		return nil, errors.New("DataStore get for r1 failed")
	}

	// Retrieving SmK and performing Assymetric Decryption
	var smk []byte
	json.Unmarshal(smkMarshalled, &smk)
	var secretKey userlib.PKEDecKey
	json.Unmarshal(userdata.UserPrK1, &secretKey)
	smk, er = userlib.PKEDec(secretKey, smk)
	if er != nil {
		return nil, er
	}

	// RETRIEVING THE FILE STRUCT
	fileContainerMarshalled, found := userlib.DatastoreGet(r2)
	if !found {
		return nil, errors.New("DataStore get for r2 failed")
	}
	var fileContainer FileContainer // COMES WITH AN EMPTY FILE
	json.Unmarshal(fileContainerMarshalled, &fileContainer)

	fileStructMarshalled := fileContainer.FileMarshalled

	// Retrieving the file struct and performing Symmetric Decryption
	var fileStruct []byte
	json.Unmarshal(fileStructMarshalled, &fileStruct)
	file := userlib.SymDec(smk, fileStruct)
	var fileFinal File
	json.Unmarshal(file, &fileFinal) /// FILE FINAL IS EMPTY

	// Saving pointers from the acquired file
	var VK userlib.DSVerifyKey
	VK, found = userlib.KeystoreGet(fileFinal.Owner + "3")
	if !found {
		return nil, errors.New("KeyStore get for VK failed")
	}

	// Saving pointers from the acquired file
	var VKmine userlib.DSVerifyKey
	VKmine, found = userlib.KeystoreGet(userdata.Username + "3")
	if !found {
		return nil, errors.New("KayStore get for VKmine failed")
	}

	var VKEditor userlib.DSVerifyKey
	VKEditor, found = userlib.KeystoreGet(fileContainer.LastEditor + "3")
	if !found {
		return nil, errors.New("KeyStore get for VKEditor failed")
	}

	///////////////////    SIGNATURE
	if userlib.DSVerify(VK, []byte(r2.String()), fileContainer.Signature) != nil {
		return nil, errors.New("Signature Failed (File container swapped)")
	}

	///////////////////    SIGNATURE 3 CHECK
	if userlib.DSVerify(VKEditor, []byte(fileContainer.FileMarshalled), fileContainer.FileSign) != nil {
		return nil, errors.New("Signature 3 Failed (File container corrupt or garbage)")
	}

	////////////////////   SIGNATURE 2 CHECK
	if userlib.DSVerify(VK, []byte(fileFinal.Owner), fileFinal.Sig) != nil {
		return nil, errors.New("Signature 2 Failed (File owner or file corrupt)")
	}

	///////////////////   SIGNATURE 1 CHECK
	var pair Pair
	pair.FileUUIDp = invite.FileUUID
	pair.SymKeyUUIDp = invite.SymKeyUUID
	MarshalledPair, er := json.Marshal(pair)
	if er != nil {
		return nil, er
	}

	if userlib.DSVerify(VKmine, MarshalledPair, invite.InvSign) != nil {
		return nil, errors.New("Signature 1 Failed (Invitation signature corrupt)")
	}

	// Saving pointers from the acquired file
	contentPntr := fileFinal.ContentPntr
	appendPntr := fileFinal.AppendPntr

	initialContainerMarshalled, found := userlib.DatastoreGet(contentPntr)
	if !found {
		return nil, errors.New("KayStore get for VKmine failed")
	}
	var initialContainer NodeContainer
	json.Unmarshal(initialContainerMarshalled, &initialContainer)

	if initialContainer.Location.String() != contentPntr.String() {
		return nil, errors.New("Initial node tampered with")
	}

	var initialReadNode ContentNode
	var initialContent []byte
	//var secondNodeUUID userlib.UUID

	decryptedContent := userlib.SymDec(smk, initialContainer.NodeMarshalled)
	json.Unmarshal(decryptedContent, &initialReadNode)

	initialContent = initialReadNode.ContentBytes
	//secondNodeUUID = initialReadNode.NextNode

	totalContent := initialContent

	userlib.DebugMsg(string(initialContent))

	current := initialReadNode.NextNode
	for {
		if current == appendPntr {
			break
		}

		sliceContainerMarshalled, found := userlib.DatastoreGet(current)
		if !found {
			return nil, errors.New("KayStore get for VKmine failed")
		}

		var sliceContainer NodeContainer
		json.Unmarshal(sliceContainerMarshalled, &sliceContainer)

		if sliceContainer.Location.String() != current.String() {
			return nil, errors.New("Node tampered with")
		}

		var VKcontentCreator userlib.DSVerifyKey
		VKcontentCreator, found = userlib.KeystoreGet(sliceContainer.CreatorUsername + "3")
		if !found {
			return nil, errors.New("KayStore get for VKmine failed")
		}

		if userlib.DSVerify(VKcontentCreator, sliceContainer.NodeMarshalled, sliceContainer.NodeSign) != nil {
			return nil, errors.New("Node Content Signature Failed (Node Content Corrupt)")
		}

		var slice ContentNode
		sliceMarshalledDecrypted := userlib.SymDec(smk, sliceContainer.NodeMarshalled)
		json.Unmarshal(sliceMarshalledDecrypted, &slice)

		nodeContent := slice.ContentBytes
		userlib.DebugMsg(string(nodeContent))

		totalContent = append(totalContent, nodeContent...)
		current = slice.NextNode
	}

	return totalContent, err
}

func (userdata *User) CreateInvitation(filename string, recipientUsername string) (
	invitationPtr uuid.UUID, err error) {

	// Define the UUID to get invitation from
	_, k1 := userlib.KeystoreGet(recipientUsername + "1")
	_, k2 := userlib.KeystoreGet(recipientUsername + "2")
	_, k3 := userlib.KeystoreGet(recipientUsername + "3")

	if k1 == false && k2 == false && k3 == false {
		return uuid.New(), errors.New("No such user")
	}

	FilenameUser := userlib.Hash([]byte(filename + string(userdata.UsernameHash) + string(userdata.UsernameHash)))
	uuid_invite, err := uuid.FromBytes(FilenameUser[:16])
	if err != nil {
		return uuid_invite, errors.New("KayStore get for VKmine failed")
	}

	// RETRIEVING THE INVITATION
	// Gets marshalled invite struct
	inviteMarshalled, found := userlib.DatastoreGet(uuid_invite)
	if !found {
		return uuid_invite, errors.New("KayStore get for VKmine failed")
	}

	var invite Invitation
	json.Unmarshal(inviteMarshalled, &invite)

	if uuid_invite.String() != invite.Location.String() {
		return uuid.New(), errors.New("Invite Location tampered with")
	}

	r1 := invite.SymKeyUUID //UUID of symmetric key
	r2 := invite.FileUUID   //UUID of file struct

	// Saving pointers from the acquired file
	var VK userlib.DSVerifyKey
	VK, found = userlib.KeystoreGet(userdata.Username + "3")
	if !found {
		return uuid_invite, errors.New("KayStore get for VKmine failed")
	}

	///////////////////   SIGNATURE 1 CHECK
	var pair Pair
	pair.FileUUIDp = invite.FileUUID
	pair.SymKeyUUIDp = invite.SymKeyUUID
	MarshalledPair, err := json.Marshal(pair)
	if err != nil {
		return uuid_invite, errors.New("KayStore get for VKmine failed")
	}

	if userlib.DSVerify(VK, MarshalledPair, invite.InvSign) != nil {
		return uuid.New(), err
	}

	// RETRIEVING THE SYMMETRIC KEY
	smkMarshalled, found := userlib.DatastoreGet(r1)
	if !found {
		return uuid_invite, errors.New("KayStore get for VKmine failed")
	}

	// Retrieving SmK and performing Assymetric Decryption
	var smk []byte
	json.Unmarshal(smkMarshalled, &smk)
	var secretKey userlib.PKEDecKey
	json.Unmarshal(userdata.UserPrK1, &secretKey)
	smk, err = userlib.PKEDec(secretKey, smk)
	if err != nil {
		return uuid_invite, errors.New("KayStore get for VKmine failed")
	}

	// Prepare the invitation for Target User
	var inviteForTarget Invitation
	var PK1 userlib.PKEEncKey
	PK1, found = userlib.KeystoreGet(recipientUsername + "1")
	if !found {
		return uuid_invite, errors.New("KayStore get for VKmine failed")
	}

	// Define the UUID to place invitation to
	invitationPtr = uuid.New()

	// Generating random UUIDs
	inviteForTarget.SymKeyUUID = uuid.New()
	inviteForTarget.FileUUID = r2

	inviteForTarget.Location = invitationPtr

	// Creating Invitation signature
	var SK userlib.DSSignKey
	json.Unmarshal(userdata.UserSignKey, &SK)

	var pairDestination Pair
	pairDestination.FileUUIDp = inviteForTarget.FileUUID
	pairDestination.SymKeyUUIDp = inviteForTarget.SymKeyUUID

	MarshalledDestinationPair, err := json.Marshal(pairDestination)
	if err != nil {
		return uuid_invite, errors.New("KayStore get for VKmine failed")
	}
	inviteForTarget.InvSign, err = userlib.DSSign(SK, MarshalledDestinationPair) // SIGNATURE 1
	if err != nil {
		return uuid_invite, errors.New("KayStore get for VKmine failed")
	}

	// Create random symmetric key
	SymKey := smk
	EncryptedSymKey, err := userlib.PKEEnc(PK1, SymKey)
	if err != nil {
		return uuid_invite, errors.New("KayStore get for VKmine failed")
	}
	EcnryptedSymKeyMarshal, err := json.Marshal(EncryptedSymKey)
	if err != nil {
		return uuid_invite, errors.New("KayStore get for VKmine failed")
	}
	userlib.DatastoreSet(inviteForTarget.SymKeyUUID, EcnryptedSymKeyMarshal)

	invitationMarshalled, err := json.Marshal(inviteForTarget)
	if err != nil {
		return uuid_invite, errors.New("KayStore get for VKmine failed")
	}

	userlib.DatastoreSet(invitationPtr, invitationMarshalled)

	return invitationPtr, nil
}

func (userdata *User) AcceptInvitation(senderUsername string, invitationPtr uuid.UUID, filename string) error {

	_, errrr := userdata.LoadFile(filename) // He is still able to load the file
	if errrr == nil {
		return errors.New("already accepted invite")
	}

	//FilenameUser := userlib.Hash([]byte(filename + string(userdata.UsernameHash)))
	uuid_invite := invitationPtr
	var err error

	// RETRIEVING THE INVITATION
	// Gets marshalled invite struct
	inviteMarshalled, found := userlib.DatastoreGet(uuid_invite)
	if !found {
		return errors.New("KayStore get for VKmine failed")
	}

	var invite Invitation
	json.Unmarshal(inviteMarshalled, &invite)

	if invitationPtr.String() != invite.Location.String() {
		return errors.New("Location of invite changed")
	}

	r1 := invite.SymKeyUUID //UUID of symmetric key
	r2 := invite.FileUUID   //UUID of file struct

	// RETRIEVING THE SYMMETRIC KEY
	smkMarshalled, found := userlib.DatastoreGet(r1)
	if !found {
		return errors.New("KayStore get for VKmine failed")
	}

	// Retrieving SmK and performing Assymetric Decryption
	var smk []byte
	json.Unmarshal(smkMarshalled, &smk)
	var secretKey userlib.PKEDecKey
	json.Unmarshal(userdata.UserPrK1, &secretKey)
	smk, err = userlib.PKEDec(secretKey, smk)
	if err != nil {
		return err
	}

	// RETRIEVING THE FILE STRUCT
	fileContainerMarshalled, found1 := userlib.DatastoreGet(r2)
	if !found1 {
		return errors.New("KayStore get for VKmine failed")
	}
	var fileContainer FileContainer // COMES WITH AN EMPTY FILE
	json.Unmarshal(fileContainerMarshalled, &fileContainer)
	fileStructMarshalled := fileContainer.FileMarshalled

	// Retrieving the file struct and performing Symmetric Decryption
	var fileStruct []byte
	json.Unmarshal(fileStructMarshalled, &fileStruct)
	file := userlib.SymDec(smk, fileStruct)
	var fileFinal File
	json.Unmarshal(file, &fileFinal) /// FILE FINAL IS EMPTY

	// Retriving the Verification Key
	var VK userlib.DSVerifyKey
	var found2 bool
	VK, found2 = userlib.KeystoreGet(senderUsername + "3")
	if !found2 {
		return errors.New("KayStore get for VKmine failed")
	}
	//PK1, _ := userlib.KeystoreGet(senderUsername + "1")
	var found3 bool
	PKOwner1, found3 := userlib.KeystoreGet(fileFinal.Owner + "1")
	if !found3 {
		return errors.New("KayStore get for VKmine failed")
	}

	///////////////////   SIGNATURE 1 CHECK
	var pair Pair
	pair.FileUUIDp = invite.FileUUID
	pair.SymKeyUUIDp = invite.SymKeyUUID
	MarshalledPair, err := json.Marshal(pair)
	if err != nil {
		return err
	}

	if userlib.DSVerify(VK, MarshalledPair, invite.InvSign) != nil {
		userlib.DebugMsg(string(invite.InvSign))
		return errors.New("Signature 1 Failed (Corrupted Invitation)")
	}
	////////

	FilenameUser := userlib.Hash([]byte(filename + string(userdata.UsernameHash) + string(userdata.UsernameHash)))
	uuid_invite, err = uuid.FromBytes(FilenameUser[:16])
	if err != nil {
		return err
	}

	var SK userlib.DSSignKey
	json.Unmarshal(userdata.UserSignKey, &SK)

	var pairDestination Pair
	pairDestination.FileUUIDp = invite.FileUUID
	pairDestination.SymKeyUUIDp = invite.SymKeyUUID
	MarshalledDestinationPair, err := json.Marshal(pairDestination)
	if err != nil {
		return err
	}
	invite.InvSign, err = userlib.DSSign(SK, MarshalledDestinationPair)
	invite.Location = uuid_invite

	if err != nil {
		return err
	}

	// Storing the Invite struct on Data Store
	InviteFile, err := json.Marshal(invite)
	if err != nil {
		return err
	}

	userlib.DatastoreSet(uuid_invite, InviteFile)

	//Creating and storing FileShareNode on Data Store
	var FileShNode FileShareNode
	FileShNode.Username = userdata.Username
	FileShNode.Filename, err = userlib.PKEEnc(PKOwner1, []byte(filename))
	if err != nil {
		return err
	}
	FileShNode.Location = uuid.New()
	FileShNode.ChildrenUUIDs = make([]userlib.UUID, 0)
	FileShNodeMarshalled, err := json.Marshal(FileShNode)
	if err != nil {
		return err
	}

	signatureBytes := []byte(FileShNode.Location.String() + FileShNode.Username)
	FileShNode.Signature, err = userlib.DSSign(SK, signatureBytes)
	if err != nil {
		return err
	}

	userlib.DatastoreSet(FileShNode.Location, FileShNodeMarshalled)

	var rootNodeMarshalled, found4 = userlib.DatastoreGet(fileFinal.Root)
	if !found4 {
		return errors.New("KayStore get for VKmine failed")
	}

	var rootNode FileShareNode
	json.Unmarshal(rootNodeMarshalled, &rootNode)

	rootNode.AddChildToParent(senderUsername, FileShNode)
	//var parentNodeMarshalled, _ = findNodeByUsername(rootNode, senderUsername)
	return nil
}

type FileShareNode struct {
	Username      string
	Filename      []byte
	Location      userlib.UUID
	ChildrenUUIDs []userlib.UUID
	Signature     []byte
}

func findNodeByUsername(node FileShareNode, username string) (FileShareNode, bool) {
	var r FileShareNode
	if node.Username == username {
		return node, true
	}

	for _, childUUID := range node.ChildrenUUIDs {
		childNode, err := userlib.DatastoreGet(childUUID)
		var childUnmarshalled FileShareNode
		json.Unmarshal(childNode, &childUnmarshalled)
		if err == false {
			var r FileShareNode
			return r, false
		}

		if childUnmarshalled.Username == username {
			return childUnmarshalled, true
		}

		foundNode, err := findNodeByUsername(childUnmarshalled, username)
		if err == false {
			return foundNode, true
		}
	}
	return r, false
}

func (root FileShareNode) AddChildToParent(parentUsername string, child FileShareNode) (userlib.UUID, error) {
	parentNode, found := findNodeByUsername(root, parentUsername)

	if !found {
		return uuid.New(), errors.New("KayStore get for VKmine failed")
	}

	///////////////////////

	verificationMarshalled, _ := userlib.DatastoreGet(parentNode.Location)
	parentNodeMarshalled, errorr := json.Marshal(parentNode)
	if errorr != nil {
		return uuid.New(), errorr
	}

	if string(parentNodeMarshalled) != string(verificationMarshalled) {
		return uuid.New(), errors.New("File Share Node deleted from location")
	}

	///////////////////////

	childUUID := child.Location
	parentNode.ChildrenUUIDs = append(parentNode.ChildrenUUIDs, childUUID)

	parentNodeMarshal, err := json.Marshal(parentNode)
	if err != nil {
		return uuid.New(), err
	}
	userlib.DatastoreSet(parentNode.Location, parentNodeMarshal)

	return childUUID, nil
}

func GetAllDescendants(node FileShareNode) ([]FileShareNode, error) {
	var descendants []FileShareNode
	descend, err := fetchDescendants(node, descendants)
	if err != nil {
		return nil, err
	}
	return descend, nil
}

func fetchDescendants(node FileShareNode, descendants []FileShareNode) ([]FileShareNode, error) {
	for _, childUUID := range node.ChildrenUUIDs {
		childData, found := userlib.DatastoreGet(childUUID)
		if !found {
			var FSN []FileShareNode
			return FSN, errors.New("KayStore get for VKmine failed")
		}
		var childNode FileShareNode
		json.Unmarshal(childData, &childNode)
		// Add this child node to the list of descendants
		descendants = append(descendants, childNode)
		// Recursively get this child's descendants
		return fetchDescendants(childNode, descendants)
	}
	return descendants, nil
}

func (userdata *User) LoadFileForRevocation(filename string) (newFile File, err error) {
	///////////////////////////////////////////////////////
	// Define the UUID to get invitation from
	FilenameUser := userlib.Hash([]byte(filename + string(userdata.UsernameHash) + string(userdata.UsernameHash)))
	uuid_invite, err := uuid.FromBytes(FilenameUser[:16])
	var resultFile File
	if err != nil {
		return resultFile, err
	}

	// RETRIEVING THE INVITATION
	// Gets marshalled invite struct
	inviteMarshalled, found := userlib.DatastoreGet(uuid_invite)

	if found == false {
		return resultFile, errors.New("Something happened")
	}

	var invite Invitation
	json.Unmarshal(inviteMarshalled, &invite)

	if uuid_invite.String() != invite.Location.String() {
		return resultFile, errors.New("Something happened")
	}

	r1 := invite.SymKeyUUID //UUID of symmetric key
	r2 := invite.FileUUID   //UUID of file struct

	// RETRIEVING THE SYMMETRIC KEY
	smkMarshalled, found := userlib.DatastoreGet(r1)
	if found == false {
		return resultFile, errors.New("Something happened")
	}

	// Retrieving SmK and performing Assymetric Decryption
	var smk []byte
	json.Unmarshal(smkMarshalled, &smk)
	var secretKey userlib.PKEDecKey
	json.Unmarshal(userdata.UserPrK1, &secretKey)
	smk, err = userlib.PKEDec(secretKey, smk)
	if err != nil {
		return resultFile, err
	}

	// RETRIEVING THE FILE STRUCT
	fileContainerMarshalled, found := userlib.DatastoreGet(r2)
	if found == false {
		return resultFile, errors.New("Something happened")
	}
	var fileContainer FileContainer // COMES WITH AN EMPTY FILE
	json.Unmarshal(fileContainerMarshalled, &fileContainer)
	fileStructMarshalled := fileContainer.FileMarshalled

	// Retrieving the file struct and performing Symmetric Decryption
	var fileStruct []byte
	json.Unmarshal(fileStructMarshalled, &fileStruct)
	file := userlib.SymDec(smk, fileStruct)
	var fileFinal File
	json.Unmarshal(file, &fileFinal) /// FILE FINAL IS EMPTY

	var VK userlib.DSVerifyKey
	VK, found = userlib.KeystoreGet(fileFinal.Owner + "3")
	if found == false {
		return resultFile, errors.New("Something happened")
	}

	var VKEditor userlib.DSVerifyKey
	VKEditor, found = userlib.KeystoreGet(fileContainer.LastEditor + "3")
	if found == false {
		return resultFile, errors.New("Something happened")
	}

	///////////////////    SIGNATURE
	if userlib.DSVerify(VK, []byte(r2.String()), fileContainer.Signature) != nil {
		return resultFile, errors.New("Signature Failed (File container swapped)")
	}

	///////////////////    SIGNATURE 3 CHECK
	if userlib.DSVerify(VKEditor, []byte(fileContainer.FileMarshalled), fileContainer.FileSign) != nil {
		return resultFile, err
	}

	////////////////////   SIGNATURE 2 CHECK
	if userlib.DSVerify(VK, []byte(fileFinal.Owner), fileFinal.Sig) != nil {
		return resultFile, err
	}

	///////////////////   SIGNATURE 1 CHECK
	var pair Pair
	pair.FileUUIDp = invite.FileUUID
	pair.SymKeyUUIDp = invite.SymKeyUUID
	MarshalledPair, err := json.Marshal(pair)
	if err != nil {
		return resultFile, err
	}
	if userlib.DSVerify(VK, MarshalledPair, invite.InvSign) != nil {
		return resultFile, err
	}

	// var newRevokedFile File
	// newRevokedFile.AppendIndex = 0
	// newRevokedFile.AppendPntr = uuid.New()
	// newRevokedFile.ContentPntr = uuid.New()
	// newRevokedFile.Filehash = fileFinal.Filehash
	// newRevokedFile.Owner = fileFinal.Owner

	// Load the old content
	contentSoFar, err := userdata.LoadFile(filename)
	if err != nil {
		return resultFile, err
	}
	userdata.StoreFile(filename, contentSoFar)

	// Saving pointers from the acquired file
	contentPntr := fileFinal.ContentPntr
	//appendPntr := fileFinal.AppendPntr

	initialContainerMarshalled, found := userlib.DatastoreGet(contentPntr)
	if found == false {
		return resultFile, errors.New("Something happened")
	}
	var initialContainer NodeContainer
	json.Unmarshal(initialContainerMarshalled, &initialContainer)

	if initialContainer.Location.String() != contentPntr.String() {
		return fileFinal, errors.New("Content node tampered with")
	}

	var initialReadNode ContentNode
	var initialContent []byte
	json.Unmarshal(initialContainer.NodeMarshalled, &initialReadNode)

	initialContent = initialReadNode.ContentBytes

	userlib.DebugMsg(string(initialContent))

	///////////
	newInviteMarshalled, found := userlib.DatastoreGet(uuid_invite)
	if found == false {
		return resultFile, errors.New("Something happened")
	}

	var newInvite Invitation
	json.Unmarshal(newInviteMarshalled, &newInvite)

	//r1New := invite.SymKeyUUID //UUID of symmetric key
	r2New := invite.FileUUID //UUID of file struct

	// RETRIEVING THE SYMMETRIC KEY
	newSmkMarshalled, found := userlib.DatastoreGet(r1)
	if found == false {
		return resultFile, errors.New("Something happened")
	}

	// Retrieving SmK and performing Assymetric Decryption
	var newSmk []byte
	json.Unmarshal(newSmkMarshalled, &newSmk)
	json.Unmarshal(userdata.UserPrK1, &secretKey)
	newSmk, err = userlib.PKEDec(secretKey, newSmk)
	if err != nil {
		return resultFile, err
	}
	// RETRIEVING THE FILE STRUCT
	newfileContainerMarshalled, found := userlib.DatastoreGet(r2New)
	if found == false {
		return resultFile, errors.New("Something happened")
	}
	var newfileContainer FileContainer // COMES WITH AN EMPTY FILE
	json.Unmarshal(newfileContainerMarshalled, &newfileContainer)
	newfileStructMarshalled := newfileContainer.FileMarshalled

	// Retrieving the file struct and performing Symmetric Decryption
	var newfileStruct []byte
	json.Unmarshal(newfileStructMarshalled, &newfileStruct)

	newFileDecrypt := userlib.SymDec(newSmk, newfileStruct)
	var newfileFinal File
	json.Unmarshal(newFileDecrypt, &newfileFinal) /// FILE FINAL IS EMPTY
	//////////////

	return newfileFinal, err
}

func (userdata *User) RevokeAccess(filename string, recipientUsername string) error {

	// Get a list of valid (or invalid) users DONE
	// Reissue the file DONE
	// Create new invitations for all valid users
	// Have valid users all accept invitations

	if userdata.Username == recipientUsername {
		return errors.New("Cannot revoke owner")
	}
	marshalledSK := userdata.UserPrK1
	var sk userlib.PKEDecKey
	json.Unmarshal(marshalledSK, &sk)

	currentFile, err := userdata.GetFile(filename)
	if err != nil {
		return err
	}

	// Get a list of all users who have access through obtaining the root
	rootNodeMarshalled, found := userlib.DatastoreGet(currentFile.Root)
	if found == false {
		return errors.New("Something happened")
	}
	var rootNode FileShareNode
	json.Unmarshal(rootNodeMarshalled, &rootNode)

	////////////
	verificationMarshalled, found := userlib.DatastoreGet(rootNode.Location)

	if !found {
		return errors.New("File Share Node deleted from location")
	}

	parentNodeMarshalled, errorr := json.Marshal(rootNode)
	if errorr != nil {
		return errorr
	}

	if string(parentNodeMarshalled) != string(verificationMarshalled) {
		return errors.New("File Share Node deleted from location")
	}
	///////////

	allUsers, err := GetAllDescendants(rootNode) // GETS BOB BUN NOT CHARLES
	if err != nil {
		return err
	}

	// Get a list of users that will be revoked siiu
	revokedUserNode, found := findNodeByUsername(rootNode, recipientUsername)
	if found == false {
		return errors.New("Something happened")
	}

	//////////
	verificationMarshalled, found1 := userlib.DatastoreGet(revokedUserNode.Location)

	if !found1 {
		return errors.New("File Share Node deleted from location")
	}

	parentNodeMarshalled, errorrr := json.Marshal(revokedUserNode)
	if errorr != nil {
		return errorrr
	}

	if string(parentNodeMarshalled) != string(verificationMarshalled) {
		return errors.New("File Share Node deleted from location")
	}
	////////////////

	revokedUsers, err := GetAllDescendants(revokedUserNode)
	if err != nil {
		return err
	}

	revokedUsers = append(revokedUsers, revokedUserNode)

	// Generate a new version of the file using helper function
	newFile, err := userdata.LoadFileForRevocation(filename)
	if err != nil {
		return err
	}

	// GET ALL DESCENDANTS DOESNT WORK PROPERLY

	for userIndex := range allUsers {

		user := allUsers[userIndex]

		////////////
		verificationMarshalled, found1 := userlib.DatastoreGet(user.Location)

		if !found1 {
			return errors.New("File Share Node deleted from location")
		}

		parentNodeMarshalled, errorrr := json.Marshal(user)
		if errorr != nil {
			return errorrr
		}

		if string(parentNodeMarshalled) != string(verificationMarshalled) {
			return errors.New("File Share Node deleted from location")
		}
		////////////

		if !elementInSlice(user, revokedUsers) {

			usernameAccess := user.Username
			usernameHash := userlib.Hash([]byte(usernameAccess))
			filenameAccess, err := userlib.PKEDec(sk, user.Filename)
			if err != nil {
				return err
			}

			// Create a new invitation at invPntr for new file
			invPntr, err := userdata.CreateInvitation(filename, usernameAccess)
			if err != nil {
				return err
			}
			newInvitationMarshalled, found := userlib.DatastoreGet(invPntr)
			if found == false {
				return errors.New("Something happened")
			}
			var newInvitation Invitation
			json.Unmarshal(newInvitationMarshalled, &newInvitation)

			// Go to recipient user's deterministic UUID and replace the invitation
			FilenameUser := userlib.Hash([]byte(string(filenameAccess) + string(usernameHash) + string(usernameHash)))
			uuid_invite, err := uuid.FromBytes(FilenameUser[:16])
			if err != nil {
				return err
			}
			userlib.DatastoreSet(uuid_invite, newInvitationMarshalled)

		} else {

			//RemoveRevokedUserUUID(rootNode, revokedUserNode.Location)
			usernameAccess := user.Username

			if usernameAccess == currentFile.Owner {
				return errors.New("Cannot revoke owner")

			}
			usernameHash := userlib.Hash([]byte(usernameAccess))
			filenameAccess, err := userlib.PKEDec(sk, user.Filename)
			if err != nil {
				return err
			}
			revokedUserFile := userlib.Hash([]byte(string(filenameAccess) + string(usernameHash) + string(usernameHash)))
			uuid_revoked, err := uuid.FromBytes(revokedUserFile[:16])
			if err != nil {
				return err
			}

			garbage := []byte("Total garbage here lol")
			userlib.DatastoreSet(uuid_revoked, garbage)
		}
	}

	newFile.Root = rootNode.Location

	return nil

}

// Helper to check if a FileShareNode is in a list
func elementInSlice(a FileShareNode, list []FileShareNode) bool {
	aMarshalled, err := json.Marshal(a)
	if err != nil {
		return false
	}

	aMarshalledStr := string(aMarshalled)

	for _, b := range list {
		bMarshalled, err := json.Marshal(b)
		if err != nil {
			continue
		}
		if aMarshalledStr == string(bMarshalled) {
			return true
		}
	}
	return false
}

func (userdata *User) GetFile(filename string) (file File, err error) {
	FilenameUser := userlib.Hash([]byte(filename + string(userdata.UsernameHash) + string(userdata.UsernameHash)))
	uuid_invite, err := uuid.FromBytes(FilenameUser[:16])
	var F File
	if err != nil {
		return F, err
	}

	// RETRIEVING THE INVITATION
	// Gets marshalled invite struct
	inviteMarshalled, found := userlib.DatastoreGet(uuid_invite)
	if found == false {
		return F, errors.New("Something happened")
	}

	if err != nil {
		return F, err
	}

	var invite Invitation
	json.Unmarshal(inviteMarshalled, &invite)

	r1 := invite.SymKeyUUID //UUID of symmetric key
	r2 := invite.FileUUID   //UUID of file struct

	// RETRIEVING THE SYMMETRIC KEY
	smkMarshalled, found := userlib.DatastoreGet(r1)
	if found == false {
		return F, errors.New("Something happened")
	}

	// Retrieving SmK and performing Assymetric Decryption
	var smk []byte
	json.Unmarshal(smkMarshalled, &smk)
	var secretKey userlib.PKEDecKey
	json.Unmarshal(userdata.UserPrK1, &secretKey)
	smk, err = userlib.PKEDec(secretKey, smk)
	if err != nil {
		return F, err
	}

	// RETRIEVING THE FILE STRUCT
	fileContainerMarshalled, found := userlib.DatastoreGet(r2)
	if found == false {
		return F, errors.New("Something happened")
	}
	var fileContainer FileContainer // COMES WITH AN EMPTY FILE
	json.Unmarshal(fileContainerMarshalled, &fileContainer)
	fileStructMarshalled := fileContainer.FileMarshalled

	// Retrieving the file struct and performing Symmetric Decryption
	var fileStruct []byte
	json.Unmarshal(fileStructMarshalled, &fileStruct)
	fileM := userlib.SymDec(smk, fileStruct)
	var fileFinal File
	json.Unmarshal(fileM, &fileFinal)

	return fileFinal, nil
}

// TO DO:

// ALL SIGNATURES: include UUID in creation and checks
// ContentNode
