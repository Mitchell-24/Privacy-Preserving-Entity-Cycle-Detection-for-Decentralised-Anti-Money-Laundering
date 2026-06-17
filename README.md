# Privacy Preserving Entity Cycle Detection for Decentralised Anti-Money Laundering

This is an implementation of the protocol presented in the thesis titled 'Privacy Preserving Entity Cycle Detection for Decentralised Anti-Money Laundering'. It is used as a demonstration of correctness and for evaluation. 



## Requirements

- Java21

## Running the implementation

The implementation can be run by creating an instance of the `Protocol` class. This requires first creating a transaction network, which is list of `BankAccount` where each account is configured with an `PlainIdentity` and sets of in-neighbours and out-neighbours, and a `SemiTrustedThirdParty`. 

By default, the implementation will automatically generate such a network based on a given size passed as a runtime argument. Thus, by default the code can be run with: 

```bash
$ java -jar Detector.jar [number_of_neighbours] [maxTTL]
```

The two parameters should be positive integers representing the following:

- `number_of_neighbours`: number of out-neighbours each vertex in the network will have ($N_{avg}$).

- `maxTTL`: the maximum number of hops from the initiating vertex ($\ell$). 



The code can be edited to run the protocol on different networks and with different parameters. Create a transaction network and make sure the first `BankAccount` in the list is the initiating vertex. After initiating a `Protocol` object, call `runSetup` with the desired parameters: 

* `numFunctions`: The number of independent hash functions used to create the Bloom filters ($k$).  
* `filterSize`: The length of the Bloom filters in bits ($l$).  
* `minTTL`: The minimum number of hops to the initiating vertex required to send a response ($\ell_{min}$).  
* `maxTTL`: The maximum number of hops from the initiating vertex a message can be propagated ($\ell$). 
* `keyLength`: The length of the modulus in the encryption key in number of bits ($bl$).

Furthermore, one can edit the `decideMatch` function in the `SemiThrustedThirdParty` class to change the matching function. 

Finally, call `startInstance`. The parameter `threaded` determines if the instance will be run in serial or parallel. 